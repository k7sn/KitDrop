plugins {
    id("com.android.application")
    kotlin("android")
}

android {
    namespace = "dev.kitdrop.android"
    compileSdk = 34

    defaultConfig {
        applicationId = "dev.kitdrop.android"
        minSdk = 26
        targetSdk = 34
        versionCode = 1
        versionName = "0.1.0"
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }

    testOptions {
        unitTests.isReturnDefaultValues = true
    }
}

dependencies {
    implementation(project(":core-protocol"))
    testImplementation("junit:junit:4.13.2")
}
