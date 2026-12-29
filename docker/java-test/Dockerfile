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
# mvnlib/ (Task 303, D-302): Maven's model builder and resolver as libraries, for the operator's
# `java-lock` command only (LockGen, in the networked relock sandbox, given only a pom.xml); never
# on a test run's classpath. Hashes computed 2026-12-26 from files whose sha1 matched Central's
# .sha1. Licences (from each pom or its parent): Maven, Maven Resolver, httpcomponents,
# commons-codec, plexus, gson, error_prone_annotations and javax.inject Apache-2.0; sisu.inject
# EPL-2.0; slf4j MIT; ASM BSD-3-Clause.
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
ADD --chmod=644 --checksum=sha256:6f3828a215c920059a5efa2fb55c233d6c54ec5cadca99ce1b1bdd10077c7ddd ${MC}/org/ow2/asm/asm/9.9.1/asm-9.9.1.jar /opt/autosp/java/mvnlib/
ADD --chmod=644 --checksum=sha256:4da851cb6abfb98bfe9eb77c5e5fc47f5414fa28b94e21b7fd9a646705dc167f ${MC}/commons-codec/commons-codec/1.21.0/commons-codec-1.21.0.jar /opt/autosp/java/mvnlib/
ADD --chmod=644 --checksum=sha256:a56e782b5b50811ac204073a355a21d915a2107fce13ec711331ad036f660fcc ${MC}/com/google/errorprone/error_prone_annotations/2.41.0/error_prone_annotations-2.41.0.jar /opt/autosp/java/mvnlib/
ADD --chmod=644 --checksum=sha256:dd0ce1b55a3ed2080cb70f9c655850cda86c206862310009dcb5e5c95265a5e0 ${MC}/com/google/code/gson/gson/2.13.2/gson-2.13.2.jar /opt/autosp/java/mvnlib/
ADD --chmod=644 --checksum=sha256:c8bc7e1c51a6d4ce72f40d2ebbabf1c4b68bfe76e732104b04381b493478e9d6 ${MC}/org/apache/httpcomponents/httpclient/4.5.14/httpclient-4.5.14.jar /opt/autosp/java/mvnlib/
ADD --chmod=644 --checksum=sha256:6c9b3dd142a09dc468e23ad39aad6f75a0f2b85125104469f026e52a474e464f ${MC}/org/apache/httpcomponents/httpcore/4.4.16/httpcore-4.4.16.jar /opt/autosp/java/mvnlib/
ADD --chmod=644 --checksum=sha256:91c77044a50c481636c32d916fd89c9118a72195390452c81065080f957de7ff ${MC}/javax/inject/javax.inject/1/javax.inject-1.jar /opt/autosp/java/mvnlib/
ADD --chmod=644 --checksum=sha256:ab57ca8fd223772c17365d121f59e94ecbf0ae59d08c03a3cb5b81071c019195 ${MC}/org/slf4j/jcl-over-slf4j/1.7.36/jcl-over-slf4j-1.7.36.jar /opt/autosp/java/mvnlib/
ADD --chmod=644 --checksum=sha256:54cc1c1ef932e3d4a903352111b42b4d3c3ed8e7a1d0de73b625309d9c3ad3e8 ${MC}/org/apache/maven/maven-artifact/3.9.16/maven-artifact-3.9.16.jar /opt/autosp/java/mvnlib/
ADD --chmod=644 --checksum=sha256:02972384eae3495801565fd27abb84cfd75a8e6d2cbb1ae0c556752ebc2b1cde ${MC}/org/apache/maven/maven-builder-support/3.9.16/maven-builder-support-3.9.16.jar /opt/autosp/java/mvnlib/
ADD --chmod=644 --checksum=sha256:f59d86a507c241bf17bbf050050d1b8b9c0d34d5010a7e2386c3cab7c83b93de ${MC}/org/apache/maven/maven-model/3.9.16/maven-model-3.9.16.jar /opt/autosp/java/mvnlib/
ADD --chmod=644 --checksum=sha256:002be86d1f53b36f559a0786034a17598d71087f1935f205a1f9e51d4dd124b3 ${MC}/org/apache/maven/maven-model-builder/3.9.16/maven-model-builder-3.9.16.jar /opt/autosp/java/mvnlib/
ADD --chmod=644 --checksum=sha256:bc3dd413b89a16b695f35a5d0496b58ea2787c30b7b6062c130d24d6d764720f ${MC}/org/apache/maven/maven-repository-metadata/3.9.16/maven-repository-metadata-3.9.16.jar /opt/autosp/java/mvnlib/
ADD --chmod=644 --checksum=sha256:a895d222283666a7320ddc76615e2e93a41fabd93ce9a6bf9ddee39272bb87b4 ${MC}/org/apache/maven/resolver/maven-resolver-api/1.9.27/maven-resolver-api-1.9.27.jar /opt/autosp/java/mvnlib/
ADD --chmod=644 --checksum=sha256:3bd98e3a426f9adcae39e3786db229e2be77e08a743ecd9be15c5ed77be3a625 ${MC}/org/apache/maven/resolver/maven-resolver-connector-basic/1.9.27/maven-resolver-connector-basic-1.9.27.jar /opt/autosp/java/mvnlib/
ADD --chmod=644 --checksum=sha256:295d48ea2a8bb3aef51888967f105fb6251997d111f13c32d28919fd9b1c951e ${MC}/org/apache/maven/resolver/maven-resolver-impl/1.9.27/maven-resolver-impl-1.9.27.jar /opt/autosp/java/mvnlib/
ADD --chmod=644 --checksum=sha256:b39ecd4da98fdac5068e6f5d16910a71f4e4d48e95e17d107f6603e18f2b3fdf ${MC}/org/apache/maven/resolver/maven-resolver-named-locks/1.9.27/maven-resolver-named-locks-1.9.27.jar /opt/autosp/java/mvnlib/
ADD --chmod=644 --checksum=sha256:72a2d6aad3708e2c708b659b292ae9587a4d170ec88f48466290318730221118 ${MC}/org/apache/maven/maven-resolver-provider/3.9.16/maven-resolver-provider-3.9.16.jar /opt/autosp/java/mvnlib/
ADD --chmod=644 --checksum=sha256:1cab02f45bc58d5f4d8e084eaf032f13ea1a5fc9021d8bd74f8360ebb6593e5a ${MC}/org/apache/maven/resolver/maven-resolver-spi/1.9.27/maven-resolver-spi-1.9.27.jar /opt/autosp/java/mvnlib/
ADD --chmod=644 --checksum=sha256:2da980ca88e8e15f2951a32a50768f0a5e202f075718f8ddbd558123e8594dcd ${MC}/org/apache/maven/resolver/maven-resolver-supplier/1.9.27/maven-resolver-supplier-1.9.27.jar /opt/autosp/java/mvnlib/
ADD --chmod=644 --checksum=sha256:3988261bd31e2e79eda802b3971992fce44756b0029557a05c7b871d3c3ddef7 ${MC}/org/apache/maven/resolver/maven-resolver-transport-file/1.9.27/maven-resolver-transport-file-1.9.27.jar /opt/autosp/java/mvnlib/
ADD --chmod=644 --checksum=sha256:723f3d9d717a693d0aac589e266b995f76e9c63edd48ecc8a0cf9e86a77e459c ${MC}/org/apache/maven/resolver/maven-resolver-transport-http/1.9.27/maven-resolver-transport-http-1.9.27.jar /opt/autosp/java/mvnlib/
ADD --chmod=644 --checksum=sha256:74a12548f0d6aad13c728666288c1e81201c24bd05bb4e4ec8c1558517b379a7 ${MC}/org/apache/maven/resolver/maven-resolver-util/1.9.27/maven-resolver-util-1.9.27.jar /opt/autosp/java/mvnlib/
ADD --chmod=644 --checksum=sha256:3ab8d7bfe68f3b6ec95c1a0a47e628edbc9d76e90634cb0a0ba121fbb11b8e42 ${MC}/org/eclipse/sisu/org.eclipse.sisu.inject/1.0.0/org.eclipse.sisu.inject-1.0.0.jar /opt/autosp/java/mvnlib/
ADD --chmod=644 --checksum=sha256:088d444dbcedfb384630d8686697ece3c401d6f33c8f8b3aa7259ea1c6996878 ${MC}/org/codehaus/plexus/plexus-interpolation/1.29/plexus-interpolation-1.29.jar /opt/autosp/java/mvnlib/
ADD --chmod=644 --checksum=sha256:05a63effd67e2d6b9d610cc82e2bd7473289d34802e57a529b28110f28af5679 ${MC}/org/codehaus/plexus/plexus-utils/3.6.1/plexus-utils-3.6.1.jar /opt/autosp/java/mvnlib/
ADD --chmod=644 --checksum=sha256:d3ef575e3e4979678dc01bf1dcce51021493b4d11fb7f1be8ad982877c16a1c0 ${MC}/org/slf4j/slf4j-api/1.7.36/slf4j-api-1.7.36.jar /opt/autosp/java/mvnlib/
COPY autosp/ /opt/autosp/java/
# --release 17: one build that every supported JDK runs. The agent first: the launcher's Gate 2
# oracle (Task 305) calls its Recorder.
RUN javac --release 17 -encoding UTF-8 -Xlint:all -Werror -d /tmp/agent-classes \
      $(find /opt/autosp/java/agent -name '*.java') \
    && printf 'Premain-Class: autosp.java.agent.Agent\n' > /tmp/agent-manifest.txt \
    && jar --create --file /opt/autosp/java/autosp-agent.jar --manifest /tmp/agent-manifest.txt \
      -C /tmp/agent-classes . \
    && javac --release 17 -encoding UTF-8 -Xlint:all -Werror -d /opt/autosp/java/classes \
      -cp '/opt/autosp/java/junit/*:/tmp/agent-classes' $(find /opt/autosp/java/src -name '*.java') \
    && javac --release 17 -encoding UTF-8 -Xlint:all -Werror \
      -d /opt/autosp/java/lockgen-classes -cp '/opt/autosp/java/mvnlib/*' \
      $(find /opt/autosp/java/lockgen -name '*.java') \
    && javac --release 17 -encoding UTF-8 -Xlint:all -Werror \
      -d /opt/autosp/java/agent-probe-classes -cp /opt/autosp/java/asm/asm-9.11.1.jar \
      $(find /opt/autosp/java/agent-probe -name '*.java') \
    && rm -r /tmp/agent-classes /tmp/agent-manifest.txt \
    && javac --release 17 -encoding UTF-8 -Xlint:all -Werror -d /tmp/standin-gen \
      $(find /opt/autosp/java/standin-gen -name '*.java') \
    && mkdir -p /tmp/standin-src/org/junit/jupiter/api \
    && java -cp "/tmp/standin-gen:/opt/autosp/java/junit/*" autosp.java.standin.Gen \
      > /tmp/standin-src/org/junit/jupiter/api/Assertions.java \
    && javac --release 17 -encoding UTF-8 -nowarn -d /opt/autosp/java/standin \
      -cp '/opt/autosp/java/junit/*' /tmp/standin-src/org/junit/jupiter/api/Assertions.java \
    && rm -r /tmp/standin-gen /tmp/standin-src \
    && chmod a+rx /opt/autosp && chmod -R a+rX /opt/autosp/java  # ADD --chmod also sets parents
