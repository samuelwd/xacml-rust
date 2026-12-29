// Times AuthzForce Core with the files that the Rust benchmark writes. All
// measurements run in one Java process.
//
// Usage: java -cp '<this folder>:<AuthzForce lib>/*' SpeedDriver.java <bench folder> <case> [seconds] [words]
//
// Each measurement has a warm-up, which gives the JVM time to compile the code.
// It takes twice the measured time, and at least 5 seconds. A run without a
// clock then gives the mean, and calls that are timed one by one give the
// median and the 99th percentile. The default for seconds is 1. With words, only
// the measurements whose names have them run, such as "JSON".
//
// The measurements are:
//
// - "request built, then evaluated": from plain values to a decision. This is
//   the one to compare with the Rust benchmark, because both include all of
//   the work.
// - "the same request decided many times": AuthzForce's engine with its own
//   request type. The request is built before the timing starts, and its
//   attributes are already sorted and hashed then. In Rust, Pdp::decide does
//   that work inside the timed call.
// - "through the XACML adapter": from a parsed XACML request to a XACML
//   response object.
// - "request JSON read, then evaluated": what AuthzForce's command line does with
//   a JSON request: read it, check it against the JSON schema and evaluate it.

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;

import oasis.names.tc.xacml._3_0.core.schema.wd_17.Attribute;
import oasis.names.tc.xacml._3_0.core.schema.wd_17.AttributeValueType;
import oasis.names.tc.xacml._3_0.core.schema.wd_17.Attributes;
import oasis.names.tc.xacml._3_0.core.schema.wd_17.Request;
import org.ow2.authzforce.core.pdp.api.AttributeFqns;
import org.ow2.authzforce.core.pdp.api.DecisionRequest;
import org.ow2.authzforce.core.pdp.api.XmlUtils;
import org.ow2.authzforce.core.pdp.api.io.XacmlJaxbParsingUtils;
import org.ow2.authzforce.core.pdp.api.value.Bags;
import org.ow2.authzforce.core.pdp.api.value.StandardDatatypes;
import org.ow2.authzforce.core.pdp.api.value.StringValue;
import org.ow2.authzforce.core.pdp.impl.BasePdpEngine;
import org.ow2.authzforce.core.pdp.impl.PdpEngineConfiguration;
import org.ow2.authzforce.core.pdp.impl.io.PdpEngineAdapters;
import org.ow2.authzforce.core.pdp.io.xacml.json.BaseXacmlJsonResultPostprocessor;
import org.ow2.authzforce.core.pdp.io.xacml.json.SingleDecisionXacmlJsonRequestPreprocessor;
import org.ow2.authzforce.xacml.json.model.XacmlJsonUtils;
import org.json.JSONObject;
import org.json.JSONTokener;
import org.xml.sax.InputSource;

public class SpeedDriver {
    interface Call { Object run() throws Exception; }

    static long warmUp;
    static long timed;
    static final int MAX_CALLS = 200_000;
    static Object sink;
    static String words;

    public static void main(String[] args) throws Exception {
        String name = args[1];
        timed = (long) (1e9 * (args.length > 2 ? Double.parseDouble(args[2]) : 1));
        words = args.length > 3 ? args[3] : "";
        warmUp = Math.max(2 * timed, 5_000_000_000L);
        Path folder = Path.of(args[0], name).toAbsolutePath();
        String expected = Files.readString(folder.resolve("expected.txt")).trim();
        byte[] requestXml = Files.readAllBytes(folder.resolve("request.xml"));
        String policy = Files.readString(folder.resolve("policy.xml"));
        boolean isSet = policy.startsWith("<PolicySet");
        String id = policy.replaceAll("(?s)^<Policy.*? Policy(Set)?Id=\"([^\"]*)\".*", "$2");
        Path conf = Files.createTempFile("pdp", ".xml");
        Files.writeString(conf, "<pdp xmlns=\"http://authzforce.github.io/core/xmlns/pdp/8\" "
            + "xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\" version=\"8.1\">"
            + "<policyProvider id=\"bench\" xsi:type=\"StaticPolicyProvider\"><policyLocation>"
            + folder.resolve("policy.xml").toUri() + "</policyLocation></policyProvider><rootPolicyRef policySet=\""
            + isSet + "\">" + id + "</rootPolicyRef></pdp>", StandardCharsets.UTF_8);

        long[] loads = new long[21];
        BasePdpEngine engine = null;
        for (int i = 0; i < loads.length; i++) {
            long start = System.nanoTime();
            engine = new BasePdpEngine(PdpEngineConfiguration.getInstance(conf.toUri().toString()));
            loads[i] = System.nanoTime() - start;
        }
        long first = loads[0];
        Arrays.sort(loads);
        System.out.printf("java\t%s\tload\tfirst %d us\tmedian %d us%n", name, first / 1000, loads[10] / 1000);

        var parser = XacmlJaxbParsingUtils.getXacmlParserFactory(false).getInstance();
        Request request = parse(parser, requestXml);
        DecisionRequest own = build(engine, request);
        var adapter = PdpEngineAdapters.newXacmlJaxbInoutAdapter(PdpEngineConfiguration.getInstance(conf.toUri().toString()));
        check(expected, engine.evaluate(own).getDecision().value());
        var prefixes = parser.getNamespacePrefixUriMap();
        check(expected, adapter.evaluate(request, prefixes).getResults().get(0).getDecision().value());

        BasePdpEngine pdp = engine;
        measure(name, "the same request decided many times", () -> pdp.evaluate(own));
        if (!name.equals("slow")) {
            measure(name, "request built, then evaluated", () -> pdp.evaluate(build(pdp, request)));
            measure(name, "through the XACML adapter", () -> adapter.evaluate(request, prefixes));
            measure(name, "request XML read, then evaluated", () -> adapter.evaluate(parse(parser, requestXml), prefixes));
            Path json = folder.resolve("request.json");
            if (Files.exists(json)) {
                byte[] requestJson = Files.readAllBytes(json);
                var config = PdpEngineConfiguration.getInstance(conf.toUri().toString());
                var result = new BaseXacmlJsonResultPostprocessor(config.getClientRequestErrorVerbosityLevel());
                var reader = SingleDecisionXacmlJsonRequestPreprocessor.LaxVariantFactory.INSTANCE.getInstance(
                    config.getAttributeValueFactoryRegistry(), config.isStrictAttributeIssuerMatchEnabled(),
                    config.isXPathEnabled(), result.getFeatures());
                var jsonAdapter = PdpEngineAdapters.newInoutAdapter(
                    JSONObject.class, JSONObject.class, config, reader, result);
                check(expected, jsonAdapter.evaluate(parseJson(requestJson))
                    .getJSONArray("Response").getJSONObject(0).getString("Decision"));
                measure(name, "request JSON read, then evaluated", () -> jsonAdapter.evaluate(parseJson(requestJson)));
            }
        }
        System.gc();
        Runtime runtime = Runtime.getRuntime();
        System.out.printf("java\t%s\theap in use after a collection\t%d KiB%n", name, (runtime.totalMemory() - runtime.freeMemory()) / 1024);
        for (String line : Files.readAllLines(Path.of("/proc/self/status"))) {
            if (line.startsWith("VmHWM:")) System.out.printf("java\t%s\tpeak memory\t%s%n", name, line.substring(6).trim());
        }
    }

    static Request parse(XmlUtils.XmlnsFilteringParser parser, byte[] xml) throws Exception {
        return (Request) parser.parse(new InputSource(new ByteArrayInputStream(xml)));
    }

    static JSONObject parseJson(byte[] json) {
        JSONObject request = new JSONObject(new JSONTokener(new ByteArrayInputStream(json)));
        XacmlJsonUtils.REQUEST_SCHEMA.validate(request);
        return request;
    }

    // Every attribute of these requests is a string.
    static DecisionRequest build(BasePdpEngine engine, Request request) {
        var builder = engine.newRequestBuilder(3, 3);
        for (Attributes group : request.getAttributes()) {
            for (Attribute attribute : group.getAttributes()) {
                List<StringValue> values = new ArrayList<>();
                for (AttributeValueType value : attribute.getAttributeValues()) {
                    values.add(new StringValue((String) value.getContent().get(0)));
                }
                var name = AttributeFqns.newInstance(group.getCategory(), Optional.empty(), attribute.getAttributeId());
                builder.putNamedAttributeIfAbsent(name, Bags.newAttributeBag(StandardDatatypes.STRING, values));
            }
        }
        return builder.build(false);
    }

    static void check(String expected, String found) {
        if (!expected.equals(found)) throw new IllegalStateException("expected " + expected + ", found " + found);
    }

    static void measure(String name, String what, Call call) throws Exception {
        if (!what.contains(words)) return;
        long start = System.nanoTime();
        long warm = 0;
        while (System.nanoTime() - start < warmUp || warm < 2) {
            sink = call.run();
            warm++;
        }
        long batch = Math.max(2, warm / 20);
        start = System.nanoTime();
        for (long i = 0; i < batch; i++) sink = call.run();
        double mean = (double) (System.nanoTime() - start) / batch;

        long[] times = new long[MAX_CALLS];
        int count = 0;
        start = System.nanoTime();
        while ((System.nanoTime() - start < timed && count < MAX_CALLS) || count < 3) {
            long before = System.nanoTime();
            sink = call.run();
            times[count++] = System.nanoTime() - before;
        }
        long[] sorted = Arrays.copyOf(times, count);
        Arrays.sort(sorted);
        System.out.printf("java\t%s\t%s\tmean %.0f ns\tmedian %d ns\tp99 %d ns\tcalls %d%n",
            name, what, mean, sorted[count / 2], sorted[count * 99 / 100], count);
    }
}
