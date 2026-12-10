import java.util.Properties

plugins {
    // Applies the right Loom variant for the Minecraft version (obfuscated or not)
    id("dev.kikugie.loom-back-compat")
}

// mod_version is shared with the NeoForge and Forge builds
val modVersion = Properties().apply { rootProject.file("../gradle.properties").inputStream().use { load(it) } }["mod_version"]
version = "$modVersion+fabric.${sc.current.version}"
base.archivesName = "sabi-auth"

val requiredJava: JavaVersion = when {
    sc.current.parsed >= "26.1" -> JavaVersion.VERSION_25
    sc.current.parsed >= "1.20.5" -> JavaVersion.VERSION_21
    else -> JavaVersion.VERSION_17
}

// common/ is plain Java shared with the NeoForge and Forge builds
sourceSets.main {
    java.srcDir(rootProject.file("../common/src/main/java"))
    resources.srcDir(rootProject.file("../common/src/main/resources"))
}

dependencies {
    minecraft("com.mojang:minecraft:${sc.current.version}")
    loomx.applyMojangMappings()
    modImplementation("net.fabricmc:fabric-loader:${sc.properties["deps.fabric_loader"]}")
    modImplementation("net.fabricmc.fabric-api:fabric-api:${sc.properties["deps.fabric_api"]}")
}

loom {
    splitEnvironmentSourceSets()
    fabricModJsonPath = rootProject.file("src/main/resources/fabric.mod.json")
    accessWidenerPath = sc.process(rootProject.file("src/main/resources/sabiauth.ct"), "build/processed.ct")
    mods {
        register("sabiauth") {
            sourceSet(sourceSets.main.get())
            sourceSet(sourceSets["client"])
        }
    }
    // Own world per version (worlds don't downgrade); client and server apart so they don't fight over logs.
    runs {
        named("server") { runDir = "run" }
        named("client") {
            runDir = "run-client"
            programArgs("--username", "SabiDev")
        }
    }
}

java {
    targetCompatibility = requiredJava
    sourceCompatibility = requiredJava
    toolchain.languageVersion = JavaLanguageVersion.of(requiredJava.majorVersion)
}

tasks {
    withType<JavaCompile>().configureEach {
        options.release = requiredJava.majorVersion.toInt()
        options.encoding = "UTF-8" // Windows would default to cp1251 and mangle the Ukrainian messages
    }
    processResources {
        val props = mapOf(
            "version" to project.version.toString(),
            "minecraft" to sc.properties["mod.mc_compat"],
            "java" to requiredJava.majorVersion,
            // 1.20.1 logs in without a configuration phase: different mixins (see LoginPhase)
            "mixins" to if (sc.current.parsed >= "1.20.5") "\"RefuseDuplicateLoginMixin\"" else "\"HoldLoginMixin\"",
        )
        inputs.properties(props)
        filesMatching("fabric.mod.json") { expand(props) }
        filesMatching("*.mixins.json") { expand(props) }
    }
}
