plugins {
    java
    // Fat-jar để nạp vào Burp: ./gradlew shadowJar → build/libs/*-all.jar (bundle gson + sqlite-jdbc;
    // montoya là compileOnly nên KHÔNG bundle — Burp tự cấp).
    id("com.github.johnrengelman.shadow") version "8.1.1"
}

group = "com.llm.injection.fuzzer"
version = "1.0.0"

java {
    toolchain {
        languageVersion.set(JavaLanguageVersion.of(17))
    }
}

// Source/comment tiếng Việt là UTF-8 — không để Gradle dùng encoding mặc định của OS.
tasks.withType<JavaCompile>().configureEach {
    options.encoding = "UTF-8"
}

repositories {
    mavenCentral()
}

dependencies {
    // Montoya API — chỉ compile-time; Burp cấp lúc chạy.
    compileOnly("net.portswigger.burp.extensions:montoya-api:2025.5")

    // Memory SQLite + JSON (serialize finding).
    implementation("org.xerial:sqlite-jdbc:3.45.3.0")
    implementation("com.google.code.gson:gson:2.11.0")
}
