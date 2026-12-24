# autosp Java test image (Task 302, D-300, D-301): a digest-pinned Eclipse Temurin JDK base plus
# autosp's launcher and the jars it runs tests with, in /opt/autosp/java. Built by
# scripts/setup-test-images.sh with network, never with customer code in the context. BASE is an
# eclipse-temurin:<major>-jdk@sha256 reference from config/java_images.toml.
#
# Each jar is fetched from Maven Central with its sha256 written here: a different file fails the
# build. The hashes were computed on 2026-12-24 from files whose sha1 matched the .sha1 Central
# publishes. Licences (from each jar's pom): JUnit 6 EPL-2.0, JUnit 4 EPL-1.0, hamcrest-core
# BSD-3-Clause, opentest4j, apiguardian and jspecify Apache-2.0, ASM BSD-3-Clause.
# ASM is fetched for the agent (Task 304) and not used yet.
ARG BASE
FROM ${BASE}
ARG MC=https://repo1.maven.org/maven2
ADD --chmod=644 --checksum=sha256:1dec64b1fc0b7c47a11302aa5b4d37d8160c041b396e27067709ce775601a7b6 ${MC}/org/junit/platform/junit-platform-launcher/6.1.3/junit-platform-launcher-6.1.3.jar /opt/autosp/java/junit/
ADD --chmod=644 --checksum=sha256:21ad7ad3a35beda16387979317be1833a72a71d812f9a66ee4b9a7bafb56334c ${MC}/org/junit/platform/junit-platform-engine/6.1.3/junit-platform-engine-6.1.3.jar /opt/autosp/java/junit/
ADD --chmod=644 --checksum=sha256:a4774ae923c109544034aeae7c762cf017fbcdd1342403ba90e0921984b608c3 ${MC}/org/junit/platform/junit-platform-commons/6.1.3/junit-platform-commons-6.1.3.jar /opt/autosp/java/junit/
ADD --chmod=644 --checksum=sha256:555d6cf20fa1710884dd01b86cc5785397ba73e21ada2d4b784f5f1a14dcafc4 ${MC}/org/junit/jupiter/junit-jupiter-api/6.1.3/junit-jupiter-api-6.1.3.jar /opt/autosp/java/junit/
ADD --chmod=644 --checksum=sha256:414559e78bbfa3bdb2eab009ac3ab1e22369ac31117c270a0bd666da115c5c6c ${MC}/org/junit/jupiter/junit-jupiter-engine/6.1.3/junit-jupiter-engine-6.1.3.jar /opt/autosp/java/junit/
ADD --chmod=644 --checksum=sha256:05c51cedba2c06a9770707391e006cee825876937dea580b94a265ce145d4939 ${MC}/org/junit/jupiter/junit-jupiter-params/6.1.3/junit-jupiter-params-6.1.3.jar /opt/autosp/java/junit/
ADD --chmod=644 --checksum=sha256:37a1e6ade75c09c5385c2830b7cda21c4b1f24a5f36ed7cd7397bc40f7dc71bc ${MC}/org/junit/vintage/junit-vintage-engine/6.1.3/junit-vintage-engine-6.1.3.jar /opt/autosp/java/junit/
ADD --chmod=644 --checksum=sha256:8e495b634469d64fb8acfa3495a065cbacc8a0fff55ce1e31007be4c16dc57d3 ${MC}/junit/junit/4.13.2/junit-4.13.2.jar /opt/autosp/java/junit/
ADD --chmod=644 --checksum=sha256:66fdef91e9739348df7a096aa384a5685f4e875584cce89386a7a47251c4d8e9 ${MC}/org/hamcrest/hamcrest-core/1.3/hamcrest-core-1.3.jar /opt/autosp/java/junit/
ADD --chmod=644 --checksum=sha256:48e2df636cab6563ced64dcdff8abb2355627cb236ef0bf37598682ddf742f1b ${MC}/org/opentest4j/opentest4j/1.3.0/opentest4j-1.3.0.jar /opt/autosp/java/junit/
ADD --chmod=644 --checksum=sha256:b509448ac506d607319f182537f0b35d71007582ec741832a1f111e5b5b70b38 ${MC}/org/apiguardian/apiguardian-api/1.1.2/apiguardian-api-1.1.2.jar /opt/autosp/java/junit/
ADD --chmod=644 --checksum=sha256:1fad6e6be7557781e4d33729d49ae1cdc8fdda6fe477bb0cc68ce351eafdfbab ${MC}/org/jspecify/jspecify/1.0.0/jspecify-1.0.0.jar /opt/autosp/java/junit/
ADD --chmod=644 --checksum=sha256:ae4e6e10d59d0a1500317764b21881ad883f8550e33c66e6142f7032c6fb566c ${MC}/org/ow2/asm/asm/9.11.1/asm-9.11.1.jar /opt/autosp/java/asm/
ADD --chmod=644 --checksum=sha256:6a5095ec53726156a78b2cd2efd45bc4e877754eca7c234f61224a53d6bfa661 ${MC}/org/ow2/asm/asm-commons/9.11.1/asm-commons-9.11.1.jar /opt/autosp/java/asm/
ADD --chmod=644 --checksum=sha256:2b15c3c1b288a9fad3bb2cd6d988ba9521554914ed1f2a2029141fa3f483154a ${MC}/org/ow2/asm/asm-tree/9.11.1/asm-tree-9.11.1.jar /opt/autosp/java/asm/
COPY autosp/ /opt/autosp/java/
# --release 17: one launcher build that every supported JDK runs.
RUN javac --release 17 -encoding UTF-8 -Xlint:all -Werror -d /opt/autosp/java/classes \
      -cp '/opt/autosp/java/junit/*' $(find /opt/autosp/java/src -name '*.java') \
    && chmod a+rx /opt/autosp && chmod -R a+rX /opt/autosp/java  # ADD --chmod also sets parents
