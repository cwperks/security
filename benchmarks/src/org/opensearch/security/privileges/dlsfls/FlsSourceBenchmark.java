/*
 * SPDX-License-Identifier: Apache-2.0
 */

package org.opensearch.security.privileges.dlsfls;

import java.io.IOException;
import java.util.Set;
import java.util.concurrent.TimeUnit;

import org.openjdk.jmh.annotations.Benchmark;
import org.openjdk.jmh.annotations.BenchmarkMode;
import org.openjdk.jmh.annotations.Fork;
import org.openjdk.jmh.annotations.Measurement;
import org.openjdk.jmh.annotations.Mode;
import org.openjdk.jmh.annotations.OutputTimeUnit;
import org.openjdk.jmh.annotations.Param;
import org.openjdk.jmh.annotations.Scope;
import org.openjdk.jmh.annotations.Setup;
import org.openjdk.jmh.annotations.State;
import org.openjdk.jmh.annotations.Warmup;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ObjectNode;

/** Measures the byte-array transformation used by FlsStoredFieldVisitor for _source. */
@State(Scope.Thread)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.MICROSECONDS)
@Fork(3)
@Warmup(iterations = 5, time = 1)
@Measurement(iterations = 10, time = 1)
public class FlsSourceBenchmark {
    public enum Shape {
        FLAT,
        NESTED,
        ARRAY
    }

    public enum Policy {
        ALL,
        INCLUDE,
        EXCLUDE,
        WILDCARD,
        MASK_ONE,
        MASK_MANY,
        COMBINED
    }

    @Param({ "10", "100", "1000" })
    public int fields;

    @Param
    public Shape shape;

    @Param
    public Policy policy;

    private byte[] source;
    private FieldPrivileges.FlsRule fls;
    private FieldMasking.FieldMaskingRule masking;
    private static final Set<String> META = Set.of("_meta");

    @Setup
    public void setup() throws Exception {
        String prefix = switch (shape) {
            case FLAT -> "";
            case NESTED -> "record.details.";
            case ARRAY -> "records.";
        };
        fls = switch (policy) {
            case INCLUDE -> FieldPrivileges.FlsRule.of(prefix + "public0");
            case EXCLUDE, COMBINED -> FieldPrivileges.FlsRule.of("~" + prefix + "private*");
            case WILDCARD -> FieldPrivileges.FlsRule.of(prefix + "public*");
            default -> FieldPrivileges.FlsRule.ALLOW_ALL;
        };
        masking = switch (policy) {
            case MASK_ONE -> FieldMasking.FieldMaskingRule.of(FieldMasking.Config.DEFAULT, prefix + "public0");
            case MASK_MANY, COMBINED -> FieldMasking.FieldMaskingRule.of(FieldMasking.Config.DEFAULT, prefix + "public*");
            default -> FieldMasking.FieldMaskingRule.ALLOW_ALL;
        };
        ObjectMapper mapper = new ObjectMapper();
        source = mapper.writeValueAsBytes(document(mapper, false));
        if (document(mapper, true).equals(mapper.readTree(filter())) == false) {
            throw new AssertionError("Unexpected filtered document for " + shape + " " + policy + " " + fields);
        }
    }

    @Benchmark
    public byte[] filter() throws IOException {
        return FlsDocumentFilter.filter(source, fls, masking, META);
    }

    private ObjectNode document(ObjectMapper mapper, boolean expected) {
        ObjectNode root = mapper.createObjectNode().put("_meta", true);
        switch (shape) {
            case FLAT -> populate(root, fields, 0, expected);
            case NESTED -> populate(root.putObject("record").putObject("details"), fields, 0, expected);
            case ARRAY -> {
                var records = root.putArray("records");
                for (int i = 0; i < fields; i += 10) {
                    populate(records.addObject(), Math.min(10, fields - i), i, expected);
                }
            }
        }
        return root;
    }

    // The expected output uses fixed examples from FlsDocumentFilterTest, independent of production rule matching.
    private void populate(ObjectNode target, int width, int offset, boolean expected) {
        for (int column = 0; column < width; column++) {
            if (column % 2 == 0) {
                if (expected && policy == Policy.INCLUDE && column != 0) {
                    continue;
                }
                boolean mask = expected
                    && (policy == Policy.MASK_MANY || policy == Policy.COMBINED || (policy == Policy.MASK_ONE && column == 0));
                boolean first = (offset + column) % 4 == 0;
                String original = first ? "y" : "y1";
                String masked = first
                    ? "4b694e9cb9ce9e0983fbe4c5df2d464949610f074460adc76bda5a9d0bcc38a5"
                    : "f16d01664d4270a4f39cdba8c89ac024380b5f249f0fbec1049497bc745cf30f";
                target.put("public" + column, mask ? masked : original);
            } else if (expected == false || policy == Policy.ALL || policy == Policy.MASK_ONE || policy == Policy.MASK_MANY) {
                target.put("private" + column, "v".repeat(170) + (offset + column));
            }
        }
    }

    /** Exercise every fixture without paying for timed JMH forks. */
    public static void main(String[] args) throws Exception {
        for (int size : new int[] { 10, 100, 1000 }) {
            for (Shape shape : Shape.values()) {
                for (Policy policy : Policy.values()) {
                    FlsSourceBenchmark fixture = new FlsSourceBenchmark();
                    fixture.fields = size;
                    fixture.shape = shape;
                    fixture.policy = policy;
                    fixture.setup();
                    System.out.println(size + " " + shape + " " + policy + " " + fixture.source.length + " bytes OK");
                }
            }
        }
    }
}
