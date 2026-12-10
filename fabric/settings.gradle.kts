// Fabric is its own Gradle build: one source tree for several Minecraft versions via Stonecutter, and Loom for 26.x
// needs Gradle itself on Java 25 (gradle/gradle-daemon-jvm.properties). NeoForge and Forge build from ../.
pluginManagement {
    repositories {
        mavenCentral()
        gradlePluginPortal()
        maven("https://maven.fabricmc.net/")
        maven("https://maven.kikugie.dev/releases") { name = "KikuGie Releases" }
        maven("https://maven.kikugie.dev/snapshots") { name = "KikuGie Snapshots" }
    }
}

plugins {
    id("dev.kikugie.stonecutter") version "0.10.1"
    // Picks the right Loom for obfuscated (<26.1) and unobfuscated (26.1+) Minecraft
    id("dev.kikugie.loom-back-compat") version "0.4.3"
}

stonecutter {
    create(rootProject) {
        versions("1.20.1", "1.21.1", "1.21.11", "26.2")
        vcsVersion = "1.21.11"
    }
}

rootProject.name = "sabi-auth-fabric"
