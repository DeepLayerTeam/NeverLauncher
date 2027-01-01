#!/usr/bin/env python3
"""Защита исходных входных данных базового выпуска в текущем дереве релиза.

Это именно проверка *исходных входных файлов*, а не ложное заявление о независимой проверке нативных
компиляторов, сетевых пакетов или бинарных результатов. CI может запускать `verify` ДО и ПОСЛЕ
каждой сборки; изменение входа блокирует продолжение, пока в контроле версий не будет намеренно
пересмотрена базовая версия.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import re
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
BASELINE = ROOT/'reproducibility'/'baseline.json'
SOURCES = (
    'VERSION', 'schemas/openapi.yaml',
    'scripts/release/inputs_guard.py',
    'scripts/release/zip-dir.py',
    'scripts/release/source-package.py',
    'scripts/release/canonical_zip.py',
    'scripts/release/build-release.sh',
    'scripts/release/delivery_verify.py',
    'scripts/release/staged_accept.py',
    'scripts/release/check_payload.py',
    'scripts/release/publish.py',
    'scripts/operations/operations_ga.py',
    'scripts/operations/restore_accept.py',
    'scripts/operations/test_restore_accept.py',
    'cli/cmd/launcher/release_commands.go',
    'cli/cmd/launcher/forge_runtime.go',
    'cli/cmd/launcher/forge_runtime_test.go',
    'cli/cmd/launcher/component_trust.go',
    'cli/cmd/launcher/component_update.go',
    'cli/cmd/launcher/component_selftest_trust.go',
    'cli/cmd/launcher/component_selftest_trust_test.go',
    'cli/cmd/launcher/release_supported_platform_1000.go',
    'cli/cmd/launcher/release_supported_platform_1000_test.go',
    'reproducibility/primary-payload.json',
    'scripts/build/bridge-plugins.sh',
    'plugins/quilt-bridge/src/main/resources/quilt.mod.json',
    'plugins/quilt-bridge/src/main/resources/fabric.mod.json',
    'plugins/quilt-bridge/src/main/resources/launcher.quilt.mixins.json',
    'plugins/quilt-bridge/src/main/java/ru/launcher/bridge/quilt/LauncherQuiltBridge.java',
    'plugins/bridge-common/src/main/java/ru/launcher/bridge/common/BridgeIntegrity.java',
    'plugins/bridge-common/src/test/java/ru/launcher/bridge/common/BridgeIntegritySourcePathsTest.java',
    'apps/plugins/quilt-bridge/src/main/java/ru/launcher/bridge/quilt/LauncherQuiltBridge.java',
    'scripts/build/retry-gradle.sh',
    'scripts/build/test_retry_gradle.py',
    'services/api/internal/httpapi/hardening_test.go',
    'sdk/api/go/client.go', 'sdk/api/go/stream_test.go',
    'sdk/api/typescript/client.ts',
    'scripts/smoke/offline/repository-policy.py',
    'scripts/smoke/offline/device-trust-e2e-matrix.py',
    'scripts/smoke/offline/session-device-risk.py',
    'scripts/smoke/offline/notarized-macos-x64-arm64-.py',
    'scripts/smoke/offline/serverbridge-forge-neoforge.py',
    'scripts/smoke/offline/serverbridge-security-certification.py',
    'scripts/acceptance/test_install_upgrade_repair.py',
    'scripts/smoke/offline/guard-windows-adversarial-ci.py',
    'scripts/ci/required_jobs.py', 'scripts/ci/build-minio.sh', '.gitattributes',
    'scripts/ci/audit_workflows.py', 'scripts/ci/test_audit_workflows.py',
    'e2e/scripts/compatibility_preflight.py', 'e2e/scripts/test_compatibility_preflight.py',
    'e2e/scripts/dispatch_server_candidates.py', 'e2e/scripts/test_dispatch_server_candidates.py',
    '.github/dependabot.yml',
    'scripts/release/test_gate_retention.py',
    'scripts/release/reproducible.py',
    'scripts/release/test_reproducible.py',
    'scripts/release/unsigned_package.py',
    'scripts/release/native_verify.py',
    'scripts/release/test_native_verify.py',
    'scripts/release/test_unsigned_package.py',
    'scripts/release/check_go_repro.py',
    'scripts/release/build-windows-desktop.ps1',
    'scripts/release/build-linux-production.sh',
    'scripts/release/build-macos-production.sh',
    'scripts/version/manage.py',
    'deploy/production/docker-compose.yml',
    'deploy/production/nginx.conf',
    'deploy/production/env.production.example',
    'scripts/smoke/docker-required/compose-ci.env',
    'scripts/smoke/docker-required/test_compose_ci_env.py',
    'scripts/smoke/docker-required/production-compose-config.sh',
    'e2e/scripts/lib/live-join.sh',
    'e2e/scripts/lib/certification-platform.sh',
    'scripts/compatibility/retry-macos-sdl3.py',
    'scripts/compatibility/test_retry_macos_sdl3.py',
    'scripts/compatibility/test_vanilla_sdl3_retry_wiring.py',
    'scripts/acceptance/inventory.py',
    'scripts/acceptance/test_inventory.py',
    'e2e/scripts/live_join.py',
    'e2e/scripts/staged_matching.py',
    'e2e/scripts/run-neoforge-certification-case.sh',
    'e2e/scripts/prepare-neoforge-ci-display.py',
    'scripts/compatibility/test_neoforge_ci_display.py',
    'e2e/scripts/test_staged_matching.py',
    'e2e/scripts/test_prepare_vanilla_1171_void_world.py',
    'e2e/scripts/observe_loader_native.py',
    'e2e/scripts/test_observe_loader_native.py',
    'e2e/scripts/run-loader-native-e2e.sh',
    'e2e/docker-compose.minecraft-e2e.yml',
    'e2e/docker-compose.federation-e2e.yml',
    'e2e/docker-compose.federation-ha.override.yml',
    'e2e/scripts/run-federation-postgres-e2e.sh',
    'scripts/ga/verify_java_ga.py',
    'scripts/ga/test_verify_java_ga.py',
    'cli/internal/discordrpc/endpoint_unix_test.go',
    'cli/internal/lanmdns/dns.go',
    'cli/internal/lanmdns/discovery.go',
    'cli/internal/lanmdns/listen_darwin.go',
    'cli/internal/lanmdns/listen_darwin_test.go',
    'scripts/compatibility/honest_validation_trust.py',
    'scripts/compatibility/durable_boundaries.py',
    'scripts/compatibility/test_historical_trust_gates.py',
    'services/api/internal/trustbaseline/evaluate.go',
    'services/api/internal/trustbaseline/evaluate_test.go',
    'services/api/internal/trustbaseline/hardware_test.go',
    'services/api/internal/httpapi/hardware_attestation.go',
    'services/api/internal/httpapi/device_trust.go',
    'services/api/internal/httpapi/device_attestation.go',
    'services/api/internal/httpapi/device_attestation_test.go',
    'services/api/internal/httpapi/device_trust_variant2_test.go',
    'services/api/internal/extensionhost/host.go',
    'services/api/internal/extensionhost/linux_status_test.go',
    'services/api/internal/httpapi/extension_host.go',
    'apps/admin/src/admin_extensions.tsx',
    'cli/internal/lanmdns/listen_other.go',
    'e2e/scripts/run-guard-migration-e2e.sh',
    'e2e/scripts/migration_catalog.py',
    'e2e/scripts/test_migration_catalog.py',
    'e2e/scripts/run-bukkit-family-migration-e2e.sh',
    'e2e/scripts/run-fabric-server-bridge-migration-e2e.sh',
    'e2e/scripts/run-forge-neoforge-server-bridge-migration-e2e.sh',
    'e2e/scripts/run-one-time-join-ticket-migration-e2e.sh',
    'e2e/scripts/run-proxy-family-migration-e2e.sh',
    'e2e/scripts/run-serverbridge-crypto-identity-migration-e2e.sh',
    'e2e/scripts/run-serverbridge-ha-hardening-migration-e2e.sh',
    'e2e/scripts/run-serverbridge-migration-stabilization-e2e.sh',
    'e2e/scripts/run-serverbridge-v2-migration-e2e.sh',
    'e2e/scripts/run-zero-patch-topology-handoff-migration-e2e.sh',
    'services/api/internal/dbmigrate/migration_names.json',
    'scripts/smoke/offline/guard-migration-compatibility-stabilization.py',
    'cli/internal/lanmdns/multicast_unix.go',
    'cli/internal/lanmdns/multicast_windows.go',
    'cli/internal/lanmdns/lan_live_test.go',
    'scripts/certification/run_integration.py',
    'scripts/certification/test_integration.py',
    'sdk/java/core/src/test/java/ru/launcher/sdk/core/RuntimeCallbacks0490Tests.java',
    'scripts/smoke/offline/loader-native-e2e.py',
    'e2e/scripts/test_live_join.py',
    'e2e/scripts/vanilla-1171-resource-ready-proxy.py',
    'e2e/scripts/test_vanilla_1171_resource_ready_proxy.py',
    'e2e/scripts/run-compatibility-case.sh',
    'e2e/scripts/run-fabric-certification-case.sh',
    'e2e/scripts/run-quilt-certification-case.sh',
    'scripts/compatibility/verify-loader-platform.py',
    'scripts/compatibility/test_verify_loader_platform.py',
    'scripts/compatibility/matrix.py',
    'scripts/compatibility/test_matrix.py',
    'scripts/compatibility/certify-jre.py',
    'scripts/compatibility/test_certify_jre.py',
    'e2e/scripts/bridge_heartbeat.py',
    'e2e/scripts/test_bridge_heartbeat.py',
    'e2e/scripts/run-minecraft-e2e.sh',
    'e2e/scripts/serverbridge-node-crypto.sh',
    'e2e/scripts/seal_fabric_remap.py',
    'e2e/scripts/test_seal_fabric_remap.py',
    'e2e/scripts/test_minecraft_e2e_trust.py',
    'e2e/scripts/game_cycle.py',
    'e2e/scripts/test_game_cycle.py',
    'e2e/scripts/publish-client-package.py',
    'e2e/scripts/test_publish_client_package.py',
    'cli/cmd/launcher/vanilla_runtime.go',
    'cli/cmd/launcher/vanilla_runtime_test.go',
    'cli/cmd/launcher/jna_native.go',
    'cli/cmd/launcher/jna_native_test.go',
    'cli/cmd/launcher/runtime_commands.go',
    'cli/cmd/launcher/server_candidate_resolution.go',
    'cli/cmd/launcher/server_candidate_resolution_test.go',
    'cli/cmd/launcher/loader_runtime.go',
    'cli/cmd/launcher/loader_runtime_test.go',
    'cli/cmd/launcher/fabric_processed_mods.go',
    'cli/cmd/launcher/fabric_processed_mods_test.go',
    'runtime/runtime/src/lib.rs',
    'scripts/ga/verify_game_cycle.py',
    'scripts/ga/test_verify_game_cycle.py',
    'scripts/ga/verify_player_cycle.py',
    'scripts/ga/test_verify_player_cycle.py',
    'scripts/certification/run_integration_variant2.py',
    'scripts/certification/test_integration_variant2.py',
    'scripts/certification/run_lan_security.py',
    'scripts/certification/test_lan_security.py',
    'e2e/scripts/bridge_probe.py',
    'e2e/scripts/minecraft-login-probe.py',
    'serverbridge/live_matrix.py',
    'serverbridge/tests/test_live_matrix.py',
    'scripts/acceptance/guard_device_bridge_real.py',
    'scripts/acceptance/test_guard_device_bridge_real.py',
    'e2e/scripts/record-serverbridge-runtime.py',
    'e2e/scripts/test_record_serverbridge_runtime.py',
    'e2e/scripts/build_server_candidates.py',
    'e2e/scripts/preserve_server_candidates.py',
    'e2e/scripts/test_preserve_server_candidates.py',
    'e2e/scripts/bootstrap_server_candidates.py',
    'e2e/scripts/test_bootstrap_server_candidates.py',
    'e2e/scripts/discover_server_images.py',
    'e2e/scripts/test_discover_server_images.py',
    'e2e/scripts/review_bootstrap_images.py',
    'e2e/scripts/test_review_bootstrap_images.py',
    'e2e/scripts/plan_server_candidates.py',
    'e2e/scripts/test_plan_server_candidates.py',
    'e2e/scripts/merge_server_candidates.py',
    'e2e/scripts/prepare_server_bundle.py',
    'e2e/scripts/fetch_server_bundle.py',
    'e2e/scripts/test_fetch_server_bundle.py',
    'e2e/scripts/route_server_candidates.py',
    'e2e/scripts/test_route_server_candidates.py',
    'runtime/runtime/src/transactional_release.rs',
    'apps/desktop/src-tauri/src/skif4er_login.rs',
    'e2e/scripts/assemble_candidate_pins.py',
    'e2e/scripts/test_assemble_candidate_pins.py',
    'e2e/scripts/run-vanilla-certification-case.sh',
    'e2e/scripts/connect_legacy_vanilla_menu.py',
    'e2e/scripts/test_connect_legacy_vanilla_menu.py',
    'e2e/scripts/select_compatibility_canaries.py',
    'e2e/scripts/test_select_compatibility_canaries.py',
    'runtime/runtime/src/bin/runtime.rs',
    'scripts/storageparity/main.go',
    'scripts/storageparity/main_test.go',
    'docs/deployment/storage-dependencies.json',
    'e2e/scripts/test_build_server_candidates.py',
    'e2e/scripts/test_merge_server_candidates.py',
    'e2e/scripts/test_prepare_server_bundle.py',
    'cli/cmd/launcher/templates/production.zip',
    'cli/internal/dbmigrate/catalog.zip',
    'prestarter/cmd/installer/embedded.bundle.zip',
    'scripts/release/test_source_extensions.py',
    'scripts/compatibility/test_windows_postload_provenance.py',
    'runtime/runtime/src/guard_ipc.rs',
    'runtime/runtime/src/supervisor.rs',
    'runtime/runtime/src/windows_module_guard.rs',
    'runtime/guard-sensor/src/hook_engine.rs',
    'runtime/guard-sensor/src/jvm_awareness.rs',
    'runtime/guard-sensor/src/lib.rs',
    'runtime/guard-sensor/src/memory_integrity.rs',
    'scripts/build/embedded_cli_assets.py',
)
SUFFIXES = ('go.mod', 'go.sum', 'Cargo.toml', 'Cargo.lock', 'package.json',
            'package-lock.json', 'npm-shrinkwrap.json', 'gradle.lockfile',
            'gradle-wrapper.properties', 'gradle-wrapper.jar', 'libs.versions.toml')


def inputs() -> list[str]:
    result = set(SOURCES)
    for path in ROOT.rglob('*'):
        if any(x in {'node_modules', 'target', 'dist', 'build', '.git', '.gradle', '__pycache__'}
               for x in path.relative_to(ROOT).parts):
            continue
        if path.is_symlink():
            # Внешние зависимости нельзя незаметно добавлять к входным данным с привязкой
            # к версии.
            if path.name in SUFFIXES:
                raise ValueError('Символическая ссылка во входных файлах выпуска: '+str(path))
            continue
        if path.is_file() and path.name in SUFFIXES:
            result.add(path.relative_to(ROOT).as_posix())
    # Инструменты выпуска и обе встроенные цепочки миграции влияют на поставляемый
    # результат. Закрепляйте полный набор исполняемых инструментов и байты миграций,
    # а не только lock-файлы.
    for folder, pattern in (
        ('scripts/release', '*.py'),
        ('scripts/release', '*.sh'),
        ('services/api/internal/dbmigrate/sql', '*.sql'),
    ):
        for path in (ROOT/folder).glob(pattern):
            if path.is_symlink():
                raise ValueError('Символическая ссылка в исходниках выпуска: '+str(path))
            result.add(path.relative_to(ROOT).as_posix())
    for path in (ROOT/'.github/workflows').glob('*.yml'):
        if path.is_symlink(): raise ValueError('Символическая ссылка в рабочем процессе: '+str(path))
        result.add(path.relative_to(ROOT).as_posix())
    for path in (ROOT/'plugins').rglob('*.gradle.kts'):
        if path.is_symlink(): raise ValueError('Символическая ссылка в сборке Gradle: '+str(path))
        result.add(path.relative_to(ROOT).as_posix())
    for path in ('settings.gradle.kts','build.gradle.kts','gradle.properties'):
        if (ROOT/path).exists(): result.add(path)
    return sorted(result)


def record() -> dict:
    files = {}
    for rel in inputs():
        path = ROOT/rel
        if not path.is_file() or path.is_symlink(): raise ValueError('Отсутствует обязательный входной файл: '+rel)
        raw = path.read_bytes()
        files[rel] = {'sha256':hashlib.sha256(raw).hexdigest(), 'size':len(raw)}
    return {'schema':'launcher.input-baseline.v1', 'release':(ROOT/'VERSION').read_text().strip(),
            'files': files}


def verify(snapshot: dict, current: dict) -> None:
    if snapshot.get('schema') != 'launcher.input-baseline.v1' or snapshot.get('release') != current.get('release'):
        raise ValueError('Неизвестная исходная база или версия выпуска')
    if current != snapshot:
        old = snapshot.get('files', {})
        new = current['files']
        changed = sorted(set(old)^set(new) | {k for k in old.keys() & new.keys() if old[k] != new[k]})
        raise ValueError('Изменились входные файлы выпуска, включая файлы фиксации зависимостей: '+', '.join(changed[:20]))


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=('verify','freeze'))
    args=parser.parse_args()
    try:
        snapshot=record()
        if args.mode=='freeze':
            if not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', snapshot['release']):
                raise ValueError('Недопустимая версия релиза')
            BASELINE.write_text(json.dumps(snapshot, indent=2, sort_keys=True)+'\n',encoding='utf8')
            print(f'Закреплено исходных файлов: {len(snapshot["files"])}')
        else:
            verify(json.loads(BASELINE.read_text(encoding='utf8')),snapshot)
            print(f'ПРОЙДЕНО: {len(snapshot["files"])} закреплённых исходных файлов не изменились')
        return 0
    except (ValueError, OSError, KeyError) as exc:
        print('Проверка исходной базы заблокирована: '+str(exc),file=sys.stderr)
        return 2

if __name__=='__main__':raise SystemExit(main())
