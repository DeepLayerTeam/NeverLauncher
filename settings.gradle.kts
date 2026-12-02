pluginManagement { repositories { maven("https://maven.fabricmc.net/"); maven("https://maven.quiltmc.org/repository/release/"); maven("https://maven.minecraftforge.net/"); maven("https://maven.neoforged.net/releases/"); mavenCentral(); gradlePluginPortal() } }
dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.PREFER_PROJECT)
    repositories {
        // Velocity 3.4's published POM imports Adventure BOM 4.26.1.
        // The primary Central hostname returned a missing POM in CI even
        // though this release is published. Try the other official Central
        // endpoint for Adventure only, retaining the normal repository chain.
        maven("https://repo1.maven.org/maven2/") {
            name = "AdventureMavenCentral"
            content { includeGroup("net.kyori") }
            mavenContent { releasesOnly() }
        }
        mavenCentral()
        maven("https://maven.fabricmc.net/")
        maven("https://maven.quiltmc.org/repository/release/")
        maven("https://repo.spongepowered.org/repository/maven-public/")
        maven("https://maven.minecraftforge.net/")
        maven("https://maven.neoforged.net/releases/")
        maven("https://repo.papermc.io/repository/maven-public/")
        maven("https://hub.spigotmc.org/nexus/content/repositories/snapshots/")
    }
}
rootProject.name = "Launcher"
include("plugins:bridge-common")
include("plugins:proxy-family-common")
include("plugins:bungee-family-common")
include("plugins:velocity-bridge")
include("plugins:bungeecord-bridge")
include("plugins:waterfall-bridge")
include("plugins:paper-bridge")
include("plugins:purpur-bridge")

include("plugins:bukkit-family-common")
include("plugins:bukkit-bridge")
include("plugins:spigot-bridge")
include("plugins:folia-bridge")
include("plugins:fabric-bridge")
include("plugins:quilt-bridge")
include("plugins:sponge-bridge")
include("plugins:vanilla-bridge")
include("plugins:modloader-family-common")
include("plugins:forge-bridge")
include("plugins:neoforge-bridge")
