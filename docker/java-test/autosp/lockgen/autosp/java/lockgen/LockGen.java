package autosp.java.lockgen;

import java.io.File;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Properties;
import java.util.TreeMap;

import org.apache.maven.model.Dependency;
import org.apache.maven.model.Model;
import org.apache.maven.model.Parent;
import org.apache.maven.model.Repository;
import org.apache.maven.model.building.DefaultModelBuilderFactory;
import org.apache.maven.model.building.DefaultModelBuildingRequest;
import org.apache.maven.model.building.FileModelSource;
import org.apache.maven.model.building.ModelBuildingRequest;
import org.apache.maven.model.building.ModelSource2;
import org.apache.maven.model.resolution.ModelResolver;
import org.apache.maven.model.resolution.UnresolvableModelException;
import org.apache.maven.repository.internal.MavenRepositorySystemUtils;
import org.eclipse.aether.DefaultRepositorySystemSession;
import org.eclipse.aether.RepositorySystem;
import org.eclipse.aether.artifact.Artifact;
import org.eclipse.aether.artifact.DefaultArtifact;
import org.eclipse.aether.collection.CollectRequest;
import org.eclipse.aether.graph.DependencyNode;
import org.eclipse.aether.graph.Exclusion;
import org.eclipse.aether.repository.LocalRepository;
import org.eclipse.aether.repository.RemoteRepository;
import org.eclipse.aether.repository.RepositoryPolicy;
import org.eclipse.aether.resolution.ArtifactRequest;
import org.eclipse.aether.resolution.ArtifactResult;
import org.eclipse.aether.supplier.RepositorySystemSupplier;

/**
 * Task 303 (D-302): the dependency list of one pom.xml, for the operator's `java-lock` command.
 *
 * <p>Maven's model builder and resolver run as libraries: no Maven, no plugin, no build extension
 * (plugins are not processed; a pom that declares extensions is refused, since they can change
 * resolution). Parent and import poms come from Maven Central only; repositories declared in any
 * pom are ignored. Runs in the networked relock sandbox (D-052) with a workspace holding only the
 * pom. Only poms are downloaded here: the dependency graph is collected, not resolved, and autosp
 * downloads and hashes the jars itself afterwards.
 *
 * <p>Task 301 S6 (trap 12): without the session's system properties a jar went missing with no
 * error, and the list matched `mvn dependency:list` only with the project as root artifact.
 *
 * <pre>
 *   LockGen POM LOCAL_REPO
 *   stdout: AUTOSP-JAR group:artifact:version:jar[:classifier] scope=SCOPE   (sorted)
 *           AUTOSP-ERROR message                                            (exit 1)
 * </pre>
 */
public final class LockGen {
    static final RemoteRepository CENTRAL = new RemoteRepository.Builder(
            "central", "default", "https://repo1.maven.org/maven2/").build();

    private final RepositorySystem system;
    private final DefaultRepositorySystemSession session;

    private LockGen(String localRepo) {
        system = new RepositorySystemSupplier().get();
        session = MavenRepositorySystemUtils.newSession();
        session.setLocalRepositoryManager(system.newLocalRepositoryManager(session, new LocalRepository(localRepo)));
        session.setChecksumPolicy(RepositoryPolicy.CHECKSUM_POLICY_FAIL);
        session.setSystemProperties(systemProperties());
    }

    public static void main(String[] args) {
        PrintStream out = new PrintStream(System.out, true, StandardCharsets.UTF_8);
        int code = 0;
        try {
            if (args.length != 2) {
                throw new IllegalArgumentException("usage: LockGen POM LOCAL_REPO");
            }
            for (String line : new LockGen(args[1]).list(new File(args[0]))) {
                out.println("AUTOSP-JAR " + line);
            }
        } catch (Exception e) {
            out.println("AUTOSP-ERROR " + String.valueOf(e.getMessage()).replace('\n', ' '));
            code = 1;
        }
        out.flush();
        System.exit(code);
    }

    static Properties systemProperties() {
        Properties sys = new Properties();
        sys.putAll(System.getProperties());
        return sys;
    }

    List<String> list(File pom) throws Exception {
        DefaultModelBuildingRequest req = new DefaultModelBuildingRequest();
        req.setPomFile(pom);
        req.setProcessPlugins(false);
        req.setTwoPhaseBuilding(false);
        req.setValidationLevel(ModelBuildingRequest.VALIDATION_LEVEL_MAVEN_3_0);
        req.setSystemProperties(systemProperties());
        req.setModelResolver(new CentralOnly());
        Model model = new DefaultModelBuilderFactory().newInstance().build(req).getEffectiveModel();
        if (model.getBuild() != null && !model.getBuild().getExtensions().isEmpty()) {
            throw new IllegalStateException("pom.xml (or a parent) declares build extensions, which can change "
                    + "the dependency list; autosp never loads them");
        }

        CollectRequest collect = new CollectRequest();
        collect.addRepository(CENTRAL);
        collect.setRootArtifact(new DefaultArtifact(
                model.getGroupId(), model.getArtifactId(), "", "pom", model.getVersion()));
        for (Dependency d : model.getDependencies()) {
            collect.addDependency(convert(d));
        }
        if (model.getDependencyManagement() != null) {
            for (Dependency d : model.getDependencyManagement().getDependencies()) {
                collect.addManagedDependency(convert(d));
            }
        }
        DependencyNode root = system.collectDependencies(session, collect).getRoot();
        TreeMap<String, String> found = new TreeMap<>();
        walk(root, found, true);
        // Maven's test run adds the platform launcher at the platform's version (tasks/303).
        String platform = null;
        for (String coords : found.keySet()) {
            if (coords.startsWith("org.junit.platform:junit-platform-engine:")) {
                platform = coords.split(":")[2];
            }
        }
        if (platform != null && found.keySet().stream()
                .noneMatch(c -> c.startsWith("org.junit.platform:junit-platform-launcher:"))) {
            found.put("org.junit.platform:junit-platform-launcher:" + platform + ":jar", "test");
        }
        List<String> lines = new ArrayList<>();
        found.forEach((coords, scope) -> lines.add(coords + " scope=" + scope));
        return lines;
    }

    private static void walk(DependencyNode node, TreeMap<String, String> found, boolean root) {
        if (!root && node.getDependency() != null) {
            Artifact a = node.getArtifact();
            String ext = a.getExtension();
            if (!ext.equals("jar")) {
                if (ext.equals("pom")) {
                    return;  // no jar of its own
                }
                throw new IllegalStateException(a + ": a ." + ext + " file; autosp locks jars only");
            }
            String coords = a.getGroupId() + ":" + a.getArtifactId() + ":" + a.getVersion() + ":jar"
                    + (a.getClassifier().isEmpty() ? "" : ":" + a.getClassifier());
            String scope = node.getDependency().getScope();
            if (scope.equals("system")) {
                throw new IllegalStateException(a + ": system scope; autosp fetches from Maven Central only");
            }
            found.put(coords, scope.isEmpty() ? "compile" : scope);
        }
        for (DependencyNode child : node.getChildren()) {
            walk(child, found, false);
        }
    }

    static org.eclipse.aether.graph.Dependency convert(Dependency d) {
        List<Exclusion> ex = new ArrayList<>();
        for (org.apache.maven.model.Exclusion e : d.getExclusions()) {
            ex.add(new Exclusion(e.getGroupId(), e.getArtifactId(), "*", "*"));
        }
        String type = d.getType() == null ? "jar" : d.getType();
        String classifier = d.getClassifier() == null ? "" : d.getClassifier();
        if (type.equals("test-jar")) {
            type = "jar";
            classifier = classifier.isEmpty() ? "tests" : classifier;
        }
        return new org.eclipse.aether.graph.Dependency(
                new DefaultArtifact(d.getGroupId(), d.getArtifactId(), classifier, type, d.getVersion()),
                d.getScope(), d.isOptional(), ex);
    }

    /** Parent and import poms from Maven Central only. */
    final class CentralOnly implements ModelResolver {
        @Override
        public ModelSource2 resolveModel(String g, String a, String v) throws UnresolvableModelException {
            try {
                ArtifactResult r = system.resolveArtifact(session,
                        new ArtifactRequest(new DefaultArtifact(g, a, "", "pom", v), List.of(CENTRAL), null));
                return new FileModelSource(r.getArtifact().getFile());
            } catch (Exception e) {
                throw new UnresolvableModelException(e.getMessage(), g, a, v, e);
            }
        }

        @Override
        public ModelSource2 resolveModel(Parent p) throws UnresolvableModelException {
            return resolveModel(p.getGroupId(), p.getArtifactId(), p.getVersion());
        }

        @Override
        public ModelSource2 resolveModel(Dependency d) throws UnresolvableModelException {
            return resolveModel(d.getGroupId(), d.getArtifactId(), d.getVersion());
        }

        @Override
        public void addRepository(Repository r) {}  // ignored on purpose: Central only

        @Override
        public void addRepository(Repository r, boolean replace) {}

        @Override
        public ModelResolver newCopy() {
            return this;
        }
    }
}
