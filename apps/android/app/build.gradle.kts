import java.util.Properties

plugins {
  alias(libs.plugins.android.application)
  alias(libs.plugins.kotlin.compose)
}

val localProps =
  Properties().apply {
    val file = rootProject.file("local.properties")
    if (file.isFile) {
      file.inputStream().use { load(it) }
    }
  }

fun resolveProvisioningProp(key: String): String {
  val gradleProp = (project.findProperty(key) as String?)?.trim().orEmpty()
  if (gradleProp.isNotEmpty()) return gradleProp
  return localProps.getProperty(key).orEmpty().trim()
}

fun escapeBuildConfigString(value: String): String =
  value.replace("\\", "\\\\").replace("\"", "\\\"")

android {
  namespace = "id.atago.pos"
  compileSdk { version = release(36) { minorApiLevel = 1 } }

  defaultConfig {
    applicationId = "id.atago.pos"
    minSdk = 26
    targetSdk = 36
    versionCode = 1
    versionName = "1.0"
    testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"

    val abis =
      (project.findProperty("atago.abis") as String?)
        ?.split(",")
        ?.map { it.trim() }
        ?.filter { it.isNotEmpty() }
        ?.takeIf { it.isNotEmpty() }
        ?: listOf("arm64-v8a")
    ndk {
      abiFilters.addAll(abis)
    }

    val serverBaseUrl = resolveProvisioningProp("atago.serverUrl")
    val serverSpkiPins = resolveProvisioningProp("atago.spkiPins")
    val serverCaPemBase64 = resolveProvisioningProp("atago.caPemBase64")
    buildConfigField("String", "ATAGO_SERVER_BASE_URL", "\"${escapeBuildConfigString(serverBaseUrl)}\"")
    buildConfigField("String", "ATAGO_SERVER_SPKI_PINS", "\"${escapeBuildConfigString(serverSpkiPins)}\"")
    buildConfigField("String", "ATAGO_SERVER_CA_PEM_BASE64", "\"${escapeBuildConfigString(serverCaPemBase64)}\"")
  }

  buildTypes {
    release {
      isCrunchPngs = false
      isMinifyEnabled = false
      proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
    }
  }

  compileOptions {
    sourceCompatibility = JavaVersion.VERSION_11
    targetCompatibility = JavaVersion.VERSION_11
  }

  buildFeatures {
    compose = true
    buildConfig = true
  }

  testOptions {
    unitTests {
      isIncludeAndroidResources = true
    }
  }

  dependenciesInfo {
    includeInApk = false
    includeInBundle = true
  }
}

dependencies {
  implementation(platform(libs.androidx.compose.bom))
  implementation(libs.androidx.activity.compose)
  implementation(libs.androidx.biometric)
  implementation(libs.androidx.fragment.ktx)
  implementation(libs.androidx.navigation.compose)
  implementation(libs.androidx.camera.camera2)
  implementation(libs.androidx.camera.lifecycle)
  implementation(libs.androidx.camera.view)
  implementation(libs.mlkit.barcode.scanning)
  implementation(libs.jna.android) {
    artifact {
      type = "aar"
    }
  }
  implementation(libs.androidx.compose.material.icons.core)
  implementation(libs.androidx.compose.material.icons.extended)
  implementation(libs.androidx.compose.material3)
  implementation(libs.androidx.compose.ui)
  implementation(libs.androidx.compose.ui.graphics)
  implementation(libs.androidx.compose.ui.tooling.preview)
  implementation(libs.androidx.core.ktx)
  implementation(libs.androidx.lifecycle.runtime.compose)
  implementation(libs.androidx.lifecycle.runtime.ktx)
  implementation(libs.androidx.lifecycle.viewmodel.compose)
  implementation(libs.kotlinx.coroutines.android)
  implementation(libs.kotlinx.coroutines.core)

  testImplementation(libs.androidx.compose.ui.test.junit4)
  testImplementation(libs.androidx.core)
  testImplementation(libs.androidx.junit)
  testImplementation(libs.junit)
  testImplementation(libs.kotlinx.coroutines.test)
  testImplementation(libs.robolectric)

  androidTestImplementation(platform(libs.androidx.compose.bom))
  androidTestImplementation(libs.androidx.compose.ui.test.junit4)
  androidTestImplementation(libs.androidx.espresso.core)
  androidTestImplementation(libs.androidx.junit)
  androidTestImplementation(libs.androidx.runner)

  debugImplementation(libs.androidx.compose.ui.test.manifest)
  debugImplementation(libs.androidx.compose.ui.tooling)
}
