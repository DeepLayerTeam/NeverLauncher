package ru.launcher.bridge.quilt;

import com.mojang.authlib.GameProfile;
import net.fabricmc.api.ModInitializer;
import net.fabricmc.fabric.api.event.lifecycle.v1.ServerLifecycleEvents;
import net.fabricmc.fabric.api.event.lifecycle.v1.ServerTickEvents;
import net.fabricmc.fabric.api.event.lifecycle.v1.ServerWorldEvents;
import net.fabricmc.fabric.api.networking.v1.ServerLoginConnectionEvents;
import net.fabricmc.fabric.api.networking.v1.ServerPlayConnectionEvents;
import org.quiltmc.loader.api.QuiltLoader;
import net.minecraft.network.ClientConnection;
import net.minecraft.server.MinecraftServer;
import net.minecraft.server.network.ServerLoginNetworkHandler;
import net.minecraft.server.world.ServerWorld;
import net.minecraft.text.Text;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import ru.launcher.bridge.common.BridgeConfig;
import ru.launcher.bridge.common.BridgeDefaults;
import ru.launcher.bridge.common.BridgeIntegrity;
import ru.launcher.bridge.common.BridgeRuntimeDescriptor;
import ru.launcher.bridge.common.BridgeRuntimeProbe;
import ru.launcher.bridge.common.BridgePlatformTelemetry;
import ru.launcher.bridge.common.BridgeControlCommand;
import ru.launcher.bridge.common.BridgeControlResult;
import ru.launcher.bridge.common.KickConfirmations;
import ru.launcher.bridge.common.PlatformControlReadback;
import ru.launcher.bridge.common.BridgeTickSampler;
import ru.launcher.bridge.common.JoinValidationResult;
import ru.launcher.bridge.common.LauncherApiClient;
import ru.launcher.bridge.common.NodeIdentity;
import ru.launcher.bridge.quilt.mixin.ServerLoginNetworkHandlerAccessor;

import java.net.InetSocketAddress;
import java.net.SocketAddress;
import java.nio.file.Path;
import java.time.Instant;
import java.util.Map;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

public final class LauncherQuiltBridge implements ModInitializer {
    private static final Logger LOGGER = LoggerFactory.getLogger("LauncherQuiltBridge");
    private static final String PLATFORM = "quilt";

    private final AtomicBoolean stopping = new AtomicBoolean(false);
    private final KickConfirmations kickConfirmations = new KickConfirmations();
    private final AtomicBoolean maintenanceMode = new AtomicBoolean(false);
    private final AtomicBoolean drainMode = new AtomicBoolean(false);
    private final ScheduledExecutorService heartbeatExecutor = Executors.newSingleThreadScheduledExecutor(task -> daemonThread(task, "heartbeat"));
    private final ThreadPoolExecutor validationExecutor = new ThreadPoolExecutor(
        2,
        8,
        60L,
        TimeUnit.SECONDS,
        new ArrayBlockingQueue<>(256),
        task -> daemonThread(task, "join"),
        new ThreadPoolExecutor.AbortPolicy()
    );

    private final BridgeTickSampler tickSampler = new BridgeTickSampler();
    private volatile long lastTelemetrySampleAt;
    private volatile RuntimeState state;
    private volatile boolean lastHeartbeatOK;
    private volatile Instant lastHeartbeatAt;

    public LauncherQuiltBridge() {
        validationExecutor.allowCoreThreadTimeOut(true);
    }

    @Override
    public void onInitialize() {
        try {
            state = loadState();
        } catch (Exception e) {
            throw new IllegalStateException("Ошибка инициализации Launcher Quilt ServerBridge", e);
        }

        ServerLoginConnectionEvents.QUERY_START.register(this::onLoginQueryStart);
        ServerPlayConnectionEvents.JOIN.register((handler, sender, server) -> onPlayerJoin(handler));
        ServerPlayConnectionEvents.DISCONNECT.register((handler, server) -> onPlayerQuit(handler));
        ServerWorldEvents.LOAD.register((server, world) -> publishWorldEvent("world.load", world));
        ServerWorldEvents.UNLOAD.register((server, world) -> publishWorldEvent("world.unload", world));
        ServerLifecycleEvents.SERVER_STARTED.register(server -> {
            RuntimeState active = state;
            if (active != null) {
                active.api.startControlChannel(command -> executeControl(server, command));
                active.api.publishEvent("server.ready", Map.of("platform", PLATFORM));
            }
            scheduleHeartbeat(0);
        });
        ServerTickEvents.START_SERVER_TICK.register(server -> tickSampler.onTickStart());
        ServerTickEvents.END_SERVER_TICK.register(this::onServerTickEnd);
        ServerLifecycleEvents.SERVER_STOPPING.register(server -> { kickConfirmations.close(); close(); });

        RuntimeState current = state;
        current.api.publishEvent("server.startup", Map.of("platform", PLATFORM));
        LOGGER.info("Мост Launcher Quilt ServerBridge {} запущен; serverId={}; nodeKeyFingerprint={}; nodePublicKey={}; sha256={}; asyncLoginGate=true; clientModRequired=false",
            BridgeDefaults.VERSION,
            current.config.serverId,
            current.identity.fingerprint(),
            current.identity.publicKeyBase64Url(),
            shortHash(current.pluginSha256) + "; runtimeId=" + current.api.runtimeId());
    }

    private void onLoginQueryStart(ServerLoginNetworkHandler handler, MinecraftServer server,
                                   net.fabricmc.fabric.api.networking.v1.LoginPacketSender sender,
                                   net.fabricmc.fabric.api.networking.v1.ServerLoginNetworking.LoginSynchronizer synchronizer) {
        if (stopping.get()) {
            handler.disconnect(Text.literal("Launcher ServerBridge завершает работу"));
            return;
        }
        if (maintenanceMode.get() || drainMode.get()) {
            handler.disconnect(Text.literal(maintenanceMode.get() ? "На сервере проводятся технические работы" : "Сервер завершает обслуживание подключений"));
            return;
        }

        LoginIdentity login = loginIdentity(handler);
        if (login.username.isBlank()) {
            handler.disconnect(Text.literal("Launcher не удалось определить игровой профиль"));
            return;
        }

        final CompletableFuture<JoinValidationResult> validation;
        try {
            validation = CompletableFuture.supplyAsync(
                () -> validateJoin(login.username, login.uuid, login.ip),
                validationExecutor
            );
        } catch (RejectedExecutionException e) {
            LOGGER.warn("Очередь проверки подключений Launcher Quilt Bridge переполнена; вход отклонён для username={}", login.username);
            handler.disconnect(Text.literal(new JoinValidationResult(false, "bridge_overloaded", "{}").userMessage()));
            return;
        }

        CompletableFuture<Void> gate = validation.handle((result, error) -> {
            if (error != null || result == null) {
                return new JoinValidationResult(false, "backend_unavailable", "{}");
            }
            return result;
        }).thenCompose(decision -> {
            RuntimeState active = state;
            if (active != null) active.api.publishEvent("player.login", Map.of(
                "username", login.username,
                "uuid", login.uuid,
                "allowed", Boolean.toString(decision.allowed),
                "reason", decision.reason == null ? "" : decision.reason
            ));
            if (decision.allowed) {
                LOGGER.info("launcher.join.allowed username={} serverId={} platform=quilt", login.username, serverId());
                return CompletableFuture.completedFuture(null);
            }
            // Синхронизатор входа Quilt может завершиться вне логического потока
            // сервера. Выполняйте отключение через исполнитель MinecraftServer и
            // блокируйте вход, пока переход состояния действительно не применён.
            return server.submit(() -> {
                handler.disconnect(Text.literal(decision.userMessage()));
                LOGGER.info("launcher.join.denied username={} reason={} platform=quilt", login.username, decision.reason);
            });
        });
        synchronizer.waitFor(gate);
    }

    private JoinValidationResult validateJoin(String username, String uuid, String ip) {
        RuntimeState current = state;
        if (current == null || stopping.get()) {
            return new JoinValidationResult(false, "bridge_runtime_unavailable", "{}");
        }
        return current.api.validateJoin(username, uuid, ip);
    }

    private RuntimeState loadState() throws Exception {
        Path configPath = QuiltLoader.getConfigDir()
            .resolve("launcher-quilt-bridge")
            .resolve("config.yml")
            .toAbsolutePath()
            .normalize();
        BridgeConfig config = BridgeConfig.load(configPath, "fabric-main");
        // Quilt 0.30 can expose a virtual CodeSource rather than the installed JAR.
        // Use the loader-owned origin of this exact mod, not a filename scan or
        // the hash of a transformed classpath directory.
        String pluginSha256 = QuiltLoader.getModContainer("launcher_quilt_bridge")
            .map(mod -> BridgeIntegrity.artifactSha256FromSourcePaths(getClass(), mod.getSourcePaths()))
            .orElse("");
        if (config.requireIntegrity && !BridgeIntegrity.isSha256(pluginSha256)) {
            throw new IllegalStateException("Не удалось вычислить SHA-256 работающего JAR моста Quilt");
        }
        NodeIdentity identity = NodeIdentity.loadOrCreate(config.identityFile);
        String loaderVersion = BridgeRuntimeProbe.packageVersion("org.quiltmc.loader.api.QuiltLoader");
        String minecraftVersion;
        try { minecraftVersion = QuiltLoader.getNormalizedGameVersion(); }
        catch (RuntimeException ignored) { minecraftVersion = BridgeRuntimeProbe.minecraftVersion(); }
        BridgeRuntimeDescriptor descriptor = BridgeRuntimeDescriptor.of(
            minecraftVersion, PLATFORM, "Quilt Loader", loaderVersion,
            loaderVersion.isBlank() ? "Quilt" : "Quilt " + loaderVersion,
            java.util.List.of(
                "heartbeat.signed",
                "join.quilt-login-query-gate",
                "artifact.sha256",
                "artifact.loader-owned",
                "runtime.discovery",
                "runtime.ed25519-attestation",
                "telemetry.server-v1",
                "events.ordered-stream-v1",
                "control.secure-channel-v1",
                "loader.quilt"
            )
        );
        LauncherApiClient api = new LauncherApiClient(config, identity, PLATFORM, BridgeDefaults.VERSION, pluginSha256, descriptor);
        return new RuntimeState(config, identity, api, pluginSha256);
    }


    private void onServerTickEnd(MinecraftServer server) {
        tickSampler.onTickEnd();
        RuntimeState current = state;
        if (current == null || stopping.get()) return;
        long now = System.currentTimeMillis();
        long interval = Math.max(5L, current.config.telemetrySampleIntervalSeconds) * 1000L;
        if (now - lastTelemetrySampleAt < interval) return;
        lastTelemetrySampleAt = now;
        collectTelemetry(server, current);
    }

    private void collectTelemetry(MinecraftServer server, RuntimeState current) {
        long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(current.config.telemetrySamplingBudgetMs);
        BridgeTickSampler.TickMetrics tick = tickSampler.snapshot();
        int online = Math.max(0, server.getPlayerManager().getCurrentPlayerCount());
        int max = Math.max(online, server.getPlayerManager().getMaxPlayerCount());
        int worlds = 0;
        long chunks = 0L;
        long entities = 0L;
        boolean complete = true;
        boolean budgetExceeded = false;
        int entityProbe = 0;

        for (ServerWorld world : server.getWorlds()) {
            worlds++;
            if (worlds > 64 || System.nanoTime() > deadline) {
                complete = false;
                budgetExceeded = true;
                break;
            }
            chunks += Math.max(0, world.getChunkManager().getLoadedChunkCount());
            for (net.minecraft.entity.Entity ignored : world.iterateEntities()) {
                entities++;
                if ((++entityProbe & 255) == 0 && System.nanoTime() > deadline) {
                    complete = false;
                    budgetExceeded = true;
                    break;
                }
            }
            if (!complete) break;
        }

        java.util.ArrayList<String> metrics = new java.util.ArrayList<>();
        metrics.add("players");
        if (tick.tps() != null) metrics.add("tps");
        if (tick.mspt() != null) metrics.add("mspt");
        metrics.add("worlds");
        metrics.add("dimensions");
        if (complete) {
            metrics.add("chunks");
            metrics.add("entities");
        }
        current.api.recordPlatformTelemetry(BridgePlatformTelemetry.server(
            tick.tps(), tick.mspt(), online, max,
            worlds, worlds,
            complete ? chunks : null,
            complete ? entities : null,
            budgetExceeded,
            metrics
        ));
    }

    private void onPlayerJoin(net.minecraft.server.network.ServerPlayNetworkHandler handler) {
        RuntimeState current = state;
        if (current == null || handler == null || handler.getPlayer() == null) return;
        var profile = handler.getPlayer().getGameProfile();
        String username = profile == null || profile.getName() == null ? "" : profile.getName();
        String uuid = profile == null || profile.getId() == null ? "" : profile.getId().toString();
        current.api.publishEvent("player.join", Map.of("username", username, "uuid", uuid));
    }

    private void onPlayerQuit(net.minecraft.server.network.ServerPlayNetworkHandler handler) {
        RuntimeState current = state;
        if (current == null || handler == null || handler.getPlayer() == null) return;
        var profile = handler.getPlayer().getGameProfile();
        String username = profile == null || profile.getName() == null ? "" : profile.getName();
        String uuid = profile == null || profile.getId() == null ? "" : profile.getId().toString();
        kickConfirmations.observedQuit(username, uuid);
        current.api.publishEvent("player.quit", Map.of("username", username, "uuid", uuid));
    }

    private void publishWorldEvent(String type, ServerWorld world) {
        RuntimeState current = state;
        if (current == null || world == null) return;
        current.api.publishEvent(type, Map.of("world", world.getRegistryKey().getValue().toString()));
    }

    private void updateRoutingModes() {
        RuntimeState current = state;
        if (current != null) current.api.setRoutingModes(maintenanceMode.get(), drainMode.get());
        triggerHeartbeat();
    }

    private BridgeControlResult executeControl(MinecraftServer server, BridgeControlCommand command) throws Exception {
        Map<String,String> payload = command.payload();
        if ("server.maintenance".equals(command.type())) {
            boolean enabled = Boolean.parseBoolean(payload.getOrDefault("enabled", "false"));
            maintenanceMode.set(enabled);
            updateRoutingModes();
            return maintenanceMode.get() == enabled ? BridgeControlResult.verified(Map.of("enabled", Boolean.toString(enabled), "mode", "maintenance")) : BridgeControlResult.indeterminate("maintenance_mode_not_observed");
        }
        if ("server.drain".equals(command.type())) {
            boolean enabled = Boolean.parseBoolean(payload.getOrDefault("enabled", "false"));
            drainMode.set(enabled);
            updateRoutingModes();
            return drainMode.get() == enabled ? BridgeControlResult.verified(Map.of("enabled", Boolean.toString(enabled), "mode", "drain")) : BridgeControlResult.indeterminate("drain_mode_not_observed");
        }
        if ("server.shutdown".equals(command.type())) {
            String reason = safeLine(payload.getOrDefault("reason", "Остановка по запросу Launcher"), 512);
            Thread thread = new Thread(() -> {
                try { Thread.sleep(1500L); } catch (InterruptedException e) { Thread.currentThread().interrupt(); return; }
                RuntimeState current = state;
                if (current != null) current.api.publishEvent("server.shutdown", Map.of("reason", reason, "source", "control-api"));
                server.stop(false);
            }, "launcher-control-shutdown");
            thread.setDaemon(true);
            thread.start();
            return BridgeControlResult.accepted(Map.of("scheduled", "true", "graceMillis", "1500"));
        }
        CompletableFuture<BridgeControlResult> future = new CompletableFuture<>();
        server.execute(() -> {
            try { future.complete(executeControlOnServerThread(server, command)); }
            catch (Throwable t) { future.completeExceptionally(t); }
        });
        try {
            BridgeControlResult result = future.get(10, TimeUnit.SECONDS);
            if ("player.kick".equals(command.type()) && "executed".equals(result.status()) && result.result().containsKey("uuid")) {
                return kickConfirmations.await(result.result().get("username"), result.result().get("uuid"), 2500);
            }
            return result;
        }
        catch (java.util.concurrent.TimeoutException e) { return BridgeControlResult.indeterminate("platform_control_timeout"); }
    }

    private BridgeControlResult executeControlOnServerThread(MinecraftServer server, BridgeControlCommand command) {
        Map<String,String> payload = command.payload();
        switch (command.type()) {
            case "player.kick" -> {
                String username = safeUsername(payload.get("username"));
                var player = server.getPlayerManager().getPlayer(username);
                if (player == null) return BridgeControlResult.failed("player_not_online");
                String uuid = player.getGameProfile().getId().toString();
                String correlation = payload.getOrDefault("sessionCorrelationId", "");
                RuntimeState current = state;
                if (!correlation.isBlank() && (current == null || stopping.get() || !current.api.matchesPlayerSession(username, correlation)))
                    return BridgeControlResult.failed("player_session_changed");
                if (!kickConfirmations.begin(username, player.getGameProfile().getId())) return BridgeControlResult.indeterminate("player_kick_already_pending");
                try { player.networkHandler.disconnect(Text.literal(safeLine(payload.getOrDefault("reason", "Отключено оператором сервера"), 512))); }
                catch (RuntimeException e) { kickConfirmations.cancel(username); throw e; }
                return BridgeControlResult.ok(Map.of("username", username, "uuid", uuid));
            }
            case "message.broadcast" -> {
                String message = safeLine(payload.getOrDefault("message", ""), 1024);
                int recipients = server.getPlayerManager().getCurrentPlayerCount();
                for (var player : server.getPlayerManager().getPlayerList()) player.sendMessage(Text.literal(message), false);
                return BridgeControlResult.ok(Map.of("recipients", Integer.toString(recipients)));
            }
            case "whitelist.add", "whitelist.remove" -> {
                String username = safeUsername(payload.get("username"));
                boolean add = command.type().endsWith(".add");
                int code = executeMinecraftCommand(server, "whitelist " + (add ? "add " : "remove ") + username);
                return code >= 0 ? PlatformControlReadback.whitelistEntry(server, username, add) : BridgeControlResult.failed("platform_command_rejected");
            }
            case "whitelist.enable", "whitelist.disable" -> {
                boolean enabled = command.type().endsWith(".enable");
                int code = executeMinecraftCommand(server, "whitelist " + (enabled ? "on" : "off"));
                return code >= 0 ? PlatformControlReadback.whitelistMode(server, enabled) : BridgeControlResult.failed("platform_command_rejected");
            }
            case "ban.add", "ban.remove" -> {
                String username = safeUsername(payload.get("username"));
                boolean add = command.type().endsWith(".add");
                String reason = add ? safeLine(payload.getOrDefault("reason", "Заблокировано оператором сервера"), 256) : "";
                int code = executeMinecraftCommand(server, (add ? "ban " : "pardon ") + username + (reason.isBlank() ? "" : " " + reason));
                return code >= 0 ? PlatformControlReadback.banEntry(server, username, add) : BridgeControlResult.failed("platform_command_rejected");
            }
            case "server.save" -> {
                int code = executeMinecraftCommand(server, "save-all flush");
                return code >= 0 ? BridgeControlResult.ok(Map.of("saved", "true")) : BridgeControlResult.failed("platform_command_rejected");
            }
            case "server.console" -> {
                String raw = payload.getOrDefault("command", "").trim();
                if (raw.startsWith("/")) raw = raw.substring(1);
                RuntimeState current = state;
                if (current == null || !current.config.isConsoleCommandAllowed(raw)) return BridgeControlResult.failed("console_command_not_allowlisted");
                if (raw.isBlank() || raw.indexOf('\n') >= 0 || raw.indexOf('\r') >= 0 || raw.indexOf('\0') >= 0) return BridgeControlResult.failed("console_command_invalid");
                int code = executeMinecraftCommand(server, raw);
                return code >= 0 ? BridgeControlResult.ok(Map.of("accepted", "true", "resultCode", Integer.toString(code))) : BridgeControlResult.failed("platform_command_rejected");
            }
            default -> { return BridgeControlResult.unsupported("unsupported_control_type"); }
        }
    }

    private static int executeMinecraftCommand(MinecraftServer server, String command) {
        server.getCommandManager().executeWithPrefix(server.getCommandSource(), command);
        return 1; // Успешная отправка; ошибки передаются через исключения.
    }

    private static String safeUsername(String value) {
        String username = value == null ? "" : value.trim();
        if (!username.matches("[A-Za-z0-9_]{1,16}")) throw new IllegalArgumentException("Некорректное имя игрока Minecraft");
        return username;
    }

    private static String safeLine(String value, int max) {
        String out = value == null ? "" : value.replace('\r', ' ').replace('\n', ' ').replace('\0', ' ').trim();
        return out.length() > max ? out.substring(0, max) : out;
    }

    private void triggerHeartbeat() {
        if (!stopping.get() && !heartbeatExecutor.isShutdown()) {
            heartbeatExecutor.execute(this::heartbeatOnce);
        }
    }

    private void scheduleHeartbeat(long delaySeconds) {
        if (stopping.get() || heartbeatExecutor.isShutdown()) return;
        heartbeatExecutor.schedule(() -> {
            if (stopping.get()) return;
            heartbeatOnce();
            RuntimeState current = state;
            scheduleHeartbeat(current == null ? 30 : current.config.heartbeatIntervalSeconds);
        }, Math.max(0, delaySeconds), TimeUnit.SECONDS);
    }

    private void heartbeatOnce() {
        RuntimeState current = state;
        if (current == null || stopping.get()) return;
        boolean ok = current.api.heartbeat(PLATFORM, BridgeDefaults.VERSION);
        boolean previous = lastHeartbeatOK;
        Instant previousAt = lastHeartbeatAt;
        lastHeartbeatOK = ok;
        lastHeartbeatAt = Instant.now();
        if (previousAt == null || previous != ok) {
            if (ok) {
                LOGGER.info("Мост Launcher Quilt ServerBridge: связь установлена; heartbeat=true serverId={}", current.config.serverId);
            } else {
                LOGGER.warn("Мост Launcher Quilt ServerBridge: нет связи; heartbeat=false serverId={} reason=rejected_or_unavailable", current.config.serverId);
            }
        }
    }

    private void close() {
        if (!stopping.compareAndSet(false, true)) return;
        RuntimeState current = state;
        if (current != null) {
            current.api.publishEvent("server.shutdown", Map.of("platform", PLATFORM));
            current.api.flushEventsNow();
            current.api.closeEventStreamCleanly();
        }
        heartbeatExecutor.shutdownNow();
        validationExecutor.shutdownNow();
        try {
            boolean heartbeatStopped = heartbeatExecutor.awaitTermination(2, TimeUnit.SECONDS);
            boolean validationStopped = validationExecutor.awaitTermination(2, TimeUnit.SECONDS);
            if (!heartbeatStopped || !validationStopped) {
                LOGGER.warn("Обработчики Launcher Quilt ServerBridge не завершились за отведённое время остановки");
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        state = null;
    }

    private String serverId() {
        RuntimeState current = state;
        return current == null ? "" : current.config.serverId;
    }

    private static LoginIdentity loginIdentity(ServerLoginNetworkHandler handler) {
        ServerLoginNetworkHandlerAccessor accessor = (ServerLoginNetworkHandlerAccessor) handler;
        GameProfile profile = accessor.launcher$getProfile();
        String username = profile != null && profile.getName() != null ? profile.getName().trim() : "";
        if (username.isBlank()) {
            String profileName = accessor.launcher$getProfileName();
            username = profileName == null ? "" : profileName.trim();
        }
        String uuid = profile != null && profile.getId() != null ? profile.getId().toString() : "";
        return new LoginIdentity(username, uuid, remoteIp(accessor.launcher$getConnection()));
    }

    private static String remoteIp(ClientConnection connection) {
        if (connection == null) return "";
        SocketAddress address = connection.getAddress();
        if (address instanceof InetSocketAddress inet) {
            if (inet.getAddress() != null) return inet.getAddress().getHostAddress();
            return inet.getHostString();
        }
        return address == null ? "" : address.toString();
    }

    private Thread daemonThread(Runnable task, String role) {
        Thread thread = new Thread(task, "launcher-quilt-bridge-" + role);
        thread.setDaemon(true);
        thread.setUncaughtExceptionHandler((t, error) -> {
            RuntimeState current = state;
            if (current != null) current.api.publishEvent("server.error", Map.of("component", role, "message", safeError(error)));
            LOGGER.error("Ошибка фонового обработчика {} ServerBridge для Quilt", role, error);
        });
        return thread;
    }

    private static String safeError(Throwable error) {
        if (error == null) return "unknown";
        String value = error.getClass().getSimpleName() + ": " + String.valueOf(error.getMessage());
        value = value.replace('\r', ' ').replace('\n', ' ').trim();
        return value.length() > 512 ? value.substring(0, 512) : value;
    }

    private static String shortHash(String hash) {
        return BridgeIntegrity.isSha256(hash) ? hash.substring(0, 12) : "unavailable";
    }

    private record RuntimeState(BridgeConfig config, NodeIdentity identity, LauncherApiClient api, String pluginSha256) {}
    private record LoginIdentity(String username, String uuid, String ip) {}
}
