import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.io.PrintStream;
import java.io.StringReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeSet;
import javax.xml.transform.stream.StreamSource;
import net.sf.saxon.s9api.Axis;
import net.sf.saxon.s9api.Processor;
import net.sf.saxon.s9api.SaxonApiException;
import net.sf.saxon.s9api.XPathCompiler;
import net.sf.saxon.s9api.XPathSelector;
import net.sf.saxon.s9api.XdmAtomicValue;
import net.sf.saxon.s9api.XdmItem;
import net.sf.saxon.s9api.XdmNode;
import net.sf.saxon.s9api.XdmNodeKind;
import net.sf.saxon.s9api.XdmSequenceIterator;
import net.sf.saxon.s9api.XdmValue;

/** Gives Saxon's answers to the cases that cases.py describes. */
class SaxonCases {
    static final Map<XdmNode, Integer> numbers = new HashMap<>();
    static final List<XdmNode> nodes = new ArrayList<>();

    static void number(XdmNode node) {
        numbers.put(node, nodes.size());
        nodes.add(node);
        if (node.getNodeKind() == XdmNodeKind.ELEMENT) {
            for (XdmSequenceIterator<XdmNode> all = node.axisIterator(Axis.ATTRIBUTE); all.hasNext();) {
                number(all.next());
            }
        }
        for (XdmSequenceIterator<XdmNode> all = node.axisIterator(Axis.CHILD); all.hasNext();) {
            number(all.next());
        }
    }

    static String atom(XdmAtomicValue value) throws SaxonApiException {
        String text = value.getStringValue().replace("\n", "\\n");
        return switch (value.getPrimitiveTypeName().getLocalName()) {
            case "boolean" -> "b " + text;
            case "double" -> "n " + text.replace("INF", "inf");
            case "integer" -> "i " + text;
            case "decimal" -> value.getTypeName().getLocalName().equals("integer") ? "i " + text : "d " + text;
            case "untypedAtomic" -> "u " + text;
            default -> "s " + text;
        };
    }

    static String answer(XdmValue value, boolean isFirstVersion) throws SaxonApiException {
        boolean allNodes = true;
        for (XdmItem item : value) {
            allNodes &= item instanceof XdmNode;
        }
        StringBuilder text = new StringBuilder();
        if (allNodes) {
            text.append("x");
            for (XdmItem item : value) {
                Integer number = numbers.get(item);
                // Namespace nodes have no number here.
                text.append(' ').append(number == null ? "?" : number.toString());
            }
            return text.toString();
        }
        if (value.size() == 1) {
            String one = atom((XdmAtomicValue) value.itemAt(0));
            // XPath 1.0 has one kind of number.
            return isFirstVersion ? one.replaceFirst("^[id] ", "n ").replaceFirst("^u ", "s ") : one;
        }
        for (XdmItem item : value) {
            text.append('(');
            text.append(item instanceof XdmNode ? "x " + numbers.get(item) : atom((XdmAtomicValue) item));
            text.append(')');
        }
        return text.toString();
    }

    /**
     * An error: its code, a "T" if it was reported before the evaluation and is not one of the syntax or the
     * names, and its message.
     */
    static String error(SaxonApiException error, boolean isBefore) {
        String code = error.getErrorCode() == null ? "" : error.getErrorCode().getLocalName();
        String kind = isBefore && !code.startsWith("XPST") ? "T" : "";
        return "!" + kind + code + " " + String.valueOf(error.getMessage()).replaceAll("\\s+", " ");
    }

    public static void main(String[] arguments) throws Exception {
        Processor processor = new Processor(false);
        processor.setConfigurationProperty(net.sf.saxon.lib.Feature.XML_VERSION, "1.0");
        PrintStream out = new PrintStream(System.out, false, StandardCharsets.UTF_8);
        BufferedReader in = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8));
        for (String line = in.readLine(); line != null; line = in.readLine()) {
            if (line.startsWith("D\t")) {
                numbers.clear();
                nodes.clear();
                String xml = line.substring(2).replace("\\n", "\n");
                number(processor.newDocumentBuilder().build(new StreamSource(new StringReader(xml))));
                out.println(line);
                continue;
            }
            String[] parts = line.split("\t");
            boolean isFirst = parts[0].equals("1");
            XPathCompiler compiler = processor.newXPathCompiler();
            compiler.setLanguageVersion(isFirst ? "1.0" : "2.0");
            compiler.setBackwardsCompatible(isFirst);
            compiler.declareNamespace("p", "urn:p");
            compiler.declareNamespace("q", "urn:q");
            XPathSelector selector = null;
            String found = "!";
            try {
                selector = compiler.compile(parts[2]).load();
            } catch (SaxonApiException error) {
                found = error(error, true);
            } catch (RuntimeException fault) {
                found = "?" + fault.getClass().getSimpleName();
            }
            try {
                if (selector != null) {
                    selector.setContextItem(nodes.get(Integer.parseInt(parts[1])));
                    found = answer(selector.evaluate(), isFirst);
                }
            } catch (SaxonApiException error) {
                found = error(error, false);
            } catch (RuntimeException fault) {
                found = "?" + fault.getClass().getSimpleName();
            }
            out.println(parts[0] + "\t" + parts[1] + "\t" + parts[2] + "\t" + found);
        }
        out.flush();
    }
}
