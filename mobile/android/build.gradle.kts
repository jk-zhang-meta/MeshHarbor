plugins {
    id("com.android.application") version "8.7.3" apply false
    id("org.jetbrains.kotlin.android") version "2.0.21" apply false
    id("org.jetbrains.kotlin.plugin.compose") version "2.0.21" apply false
    id("org.jetbrains.kotlin.plugin.serialization") version "2.0.21" apply false
}

val externalBuildDir = System.getenv("MESHHARBOR_ANDROID_BUILD_DIR")
if (!externalBuildDir.isNullOrBlank()) {
    allprojects {
        layout.buildDirectory.set(file("$externalBuildDir/${project.name}"))
    }
}

