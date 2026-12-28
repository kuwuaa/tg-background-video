plugins {
    `java-library`
}

java {
    sourceCompatibility = JavaVersion.VERSION_11
    targetCompatibility = JavaVersion.VERSION_11
}

val androidStub by sourceSets.creating {
    java.srcDir("src/androidStub/java")
}

dependencies {
    compileOnly(androidStub.output)
}

tasks.named<JavaCompile>("compileJava") {
    dependsOn(tasks.named("compileAndroidStubJava"))
}
