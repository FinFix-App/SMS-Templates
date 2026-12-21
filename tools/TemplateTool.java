import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.text.SimpleDateFormat;
import java.time.ZoneId;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Zero-dependency JVM validator, test runner, and bundle builder for FinFix community SMS/Push templates.
 * Uses the exact same named-group regex rewriting rules as FinFix's Android NamedRegexPattern (JDK Pattern + flags 66).
 *
 * Usage:
 *   java tools/TemplateTool.java test [--strict-tests]
 *   java tools/TemplateTool.java build
 */
public final class TemplateTool {
    private static final int MAX_REGEX_LENGTH = 2000;
    private static final int MAX_REGEX_STEPS = 250_000;
    private static final int FLAGS = Pattern.CASE_INSENSITIVE | Pattern.UNICODE_CASE; // 66, same as Android NamedRegexPattern.compile(raw, 66)
    private static final Pattern NESTED_QUANTIFIER = Pattern.compile("\\([^()]*[+*][^()]*\\)[+*]");
    private static final Set<String> SUPPORTED_OPS = Set.of(
        "expenditure", "income", "to_cash", "from_cash", "transfer", "money_back", "ignore"
    );

    public static void main(String[] args) throws Exception {
        String command = args.length > 0 && !args[0].startsWith("--") ? args[0] : "test";
        boolean strictTests = Arrays.asList(args).contains("--strict-tests");
        Path root = Path.of(".").toAbsolutePath().normalize();
        switch (command) {
            case "test" -> runTests(root, strictTests);
            case "build" -> {
                runTests(root, strictTests);
                buildDist(root);
            }
            default -> {
                System.err.println("Unknown command: " + command + ". Expected 'test' or 'build'.");
                System.exit(2);
            }
        }
    }

    @SuppressWarnings("unchecked")
    private static void runTests(Path root, boolean strictTests) throws Exception {
        Map<String, String> currencies = loadCurrencyMap(root.resolve("currencies.json"));
        List<Path> bankFiles = listBankFiles(root.resolve("banks"));
        if (bankFiles.isEmpty()) {
            throw new IllegalStateException("No bank JSON files found in banks/");
        }

        int totalPatterns = 0;
        int totalTests = 0;
        List<String> failures = new ArrayList<>();

        for (Path file : bankFiles) {
            String fileName = file.getFileName().toString();
            Map<String, Object> bankObj = asObject(JsonParser.parse(Files.readString(file, StandardCharsets.UTF_8)), fileName);
            String bankName = asString(bankObj.get("bankName"));
            List<Object> senders = asArray(bankObj.get("senderNumbers"), fileName + ".senderNumbers");
            List<Object> patternsRaw = asArray(bankObj.get("smsPatterns"), fileName + ".smsPatterns");
            List<Object> testsRaw = bankObj.containsKey("tests") ? asArray(bankObj.get("tests"), fileName + ".tests") : List.of();

            if (bankName == null || bankName.isBlank()) failures.add(fileName + ": missing bankName");
            if (senders.isEmpty()) failures.add(fileName + ": senderNumbers must not be empty");
            if (patternsRaw.isEmpty()) failures.add(fileName + ": smsPatterns must not be empty");
            if (testsRaw.isEmpty()) {
                if (strictTests) {
                    failures.add(fileName + ": must include at least one test case");
                } else {
                    System.out.println("WARN: " + fileName + ": no test cases (imported bank)");
                }
            }
            if (bankObj.containsKey("dateFormats")) {
                List<Object> dateFormatsRaw = asArray(bankObj.get("dateFormats"), fileName + ".dateFormats");
                for (int i = 0; i < dateFormatsRaw.size(); i++) {
                    Object rawFormat = dateFormatsRaw.get(i);
                    String format = rawFormat instanceof String s ? s : null;
                    if (format == null || format.isBlank()) {
                        failures.add(fileName + ".dateFormats[" + i + "]: blank date format is not allowed");
                        continue;
                    }
                    try {
                        new SimpleDateFormat(format, Locale.US);
                    } catch (IllegalArgumentException e) {
                        failures.add(fileName + ".dateFormats[" + i + "]: invalid date format '" + format + "': " + e.getMessage());
                    }
                }
            }

            List<CompiledRule> compiledRules = new ArrayList<>();
            for (int i = 0; i < patternsRaw.size(); i++) {
                Map<String, Object> p = asObject(patternsRaw.get(i), fileName + ".smsPatterns[" + i + "]");
                String op = asString(p.get("operationType"));
                String regex = asString(p.get("regexp"));
                String fixedCardCode = asString(p.get("fixedCardCode"));
                String fixedCardCodeFrom = asString(p.get("fixedCardCodeFrom"));
                String label = fileName + ".smsPatterns[" + i + "]";

                if (op == null || !SUPPORTED_OPS.contains(op.toLowerCase(Locale.ROOT))) {
                    failures.add(label + ": unsupported operationType '" + op + "'");
                    continue;
                }
                if (regex == null || regex.isBlank()) {
                    failures.add(label + ": empty regexp");
                    continue;
                }
                if (regex.length() > MAX_REGEX_LENGTH) {
                    failures.add(label + ": regexp exceeds " + MAX_REGEX_LENGTH + " chars");
                    continue;
                }
                if (!"ignore".equalsIgnoreCase(op) && !regex.contains("(?<VALUE>")) {
                    if ("ПУСТО".equals(regex)) {
                        System.out.println("WARN: " + label + ": legacy placeholder without (?<VALUE>...); accepted as non-matching legacy rule");
                    } else {
                        failures.add(label + ": non-ignore pattern must contain (?<VALUE>...)");
                        continue;
                    }
                }
                boolean nestedHeuristic = NESTED_QUANTIFIER.matcher(regex).find();
                NamedPattern compiled;
                try {
                    compiled = NamedPattern.compile(regex, FLAGS);
                } catch (Exception e) {
                    failures.add(label + ": regex compile error: " + e.getMessage());
                    continue;
                }
                // ReDoS probe
                try {
                    String probe = "a".repeat(64) + " 12345678901234567890 " + "!".repeat(32);
                    compiled.match(probe, 100_000);
                } catch (StepLimitExceeded e) {
                    failures.add(label + ": catastrophic backtracking / ReDoS detected");
                    continue;
                }
                if (nestedHeuristic) {
                    System.out.println("WARN: " + label + ": nested quantifier heuristic matched, but bounded ReDoS probe passed; accepted legacy pattern");
                }
                compiledRules.add(new CompiledRule(op.toLowerCase(Locale.ROOT), compiled, fixedCardCode, fixedCardCodeFrom));
                totalPatterns++;
            }

            // Execute all test cases in top-to-bottom priority order (exact FinFix runtime semantics).
            for (int t = 0; t < testsRaw.size(); t++) {
                totalTests++;
                Map<String, Object> tc = asObject(testsRaw.get(t), fileName + ".tests[" + t + "]");
                String testName = Optional.ofNullable(asString(tc.get("name"))).orElse("#" + t);
                String input = asString(tc.get("input"));
                Boolean expectMatch = tc.get("expectMatch") instanceof Boolean b ? b : Boolean.TRUE;
                Map<String, Object> expect = tc.get("expect") instanceof Map<?, ?> ? asObject(tc.get("expect"), "expect") : Map.of();
                String prefix = fileName + " [" + testName + "]";

                if (input == null) {
                    failures.add(prefix + ": missing input");
                    continue;
                }

                MatchOutcome actual = matchFirst(compiledRules, input, currencies);
                if (!expectMatch) {
                    if (actual != null) {
                        failures.add(prefix + ": expected NO match, but matched operationType=" + actual.operationType);
                    }
                    continue;
                }
                if (actual == null) {
                    failures.add(prefix + ": expected match, but no pattern matched input: " + input);
                    continue;
                }
                if (expect.containsKey("operationType")) {
                    String expOp = asString(expect.get("operationType"));
                    if (!Objects.equals(expOp, actual.operationType)) {
                        failures.add(prefix + ": operationType expected=" + expOp + " actual=" + actual.operationType);
                    }
                }
                if (expect.containsKey("value")) {
                    Double expVal = asDouble(expect.get("value"));
                    if (actual.value == null || Math.abs(expVal - actual.value) > 0.001) {
                        failures.add(prefix + ": value expected=" + expVal + " actual=" + actual.value);
                    }
                }
                if (expect.containsKey("valueCurrency")) {
                    String expCur = asString(expect.get("valueCurrency"));
                    if (!Objects.equals(expCur, actual.valueCurrency)) {
                        failures.add(prefix + ": valueCurrency expected=" + expCur + " actual=" + actual.valueCurrency);
                    }
                }
                if (expect.containsKey("cardCode")) {
                    String expCard = asString(expect.get("cardCode"));
                    if (!Objects.equals(expCard, actual.cardCode)) {
                        failures.add(prefix + ": cardCode expected=" + expCard + " actual=" + actual.cardCode);
                    }
                }
                if (expect.containsKey("cardCodeFrom")) {
                    String expCardFrom = asString(expect.get("cardCodeFrom"));
                    if (!Objects.equals(expCardFrom, actual.cardCodeFrom)) {
                        failures.add(prefix + ": cardCodeFrom expected=" + expCardFrom + " actual=" + actual.cardCodeFrom);
                    }
                }
                if (expect.containsKey("seller")) {
                    String expSeller = asString(expect.get("seller"));
                    if (!Objects.equals(expSeller, actual.seller)) {
                        failures.add(prefix + ": seller expected='" + expSeller + "' actual='" + actual.seller + "'");
                    }
                }
                if (expect.containsKey("balance")) {
                    Double expBal = asDouble(expect.get("balance"));
                    if (actual.balance == null || Math.abs(expBal - actual.balance) > 0.001) {
                        failures.add(prefix + ": balance expected=" + expBal + " actual=" + actual.balance);
                    }
                }
            }
        }

        if (!failures.isEmpty()) {
            System.err.println("VALIDATION FAILED (" + failures.size() + " errors):");
            for (String f : failures) System.err.println("  - " + f);
            System.exit(1);
        }
        System.out.println("OK: validated " + bankFiles.size() + " banks, " + totalPatterns + " patterns, " + totalTests + " test cases.");
    }

    @SuppressWarnings("unchecked")
    private static void buildDist(Path root) throws Exception {
        Map<String, Object> curRoot = asObject(
            JsonParser.parse(Files.readString(root.resolve("currencies.json"), StandardCharsets.UTF_8)),
            "currencies.json"
        );
        List<Object> smsCurrencies = asArray(curRoot.get("smsCurrencies"), "smsCurrencies");
        List<Path> bankFiles = listBankFiles(root.resolve("banks"));

        List<Object> banksOut = new ArrayList<>();
        for (Path file : bankFiles) {
            Map<String, Object> bankObj = asObject(JsonParser.parse(Files.readString(file, StandardCharsets.UTF_8)), file.toString());
            Map<String, Object> cleanBank = new LinkedHashMap<>();
            cleanBank.put("bankName", bankObj.get("bankName"));
            cleanBank.put("senderNumbers", bankObj.get("senderNumbers"));
            cleanBank.put("dateFormats", bankObj.getOrDefault("dateFormats", List.of("dd.MM.yy", "dd.MM.yyyy", "yyyy-MM-dd")));
            List<Object> cleanPatterns = new ArrayList<>();
            for (Object item : asArray(bankObj.get("smsPatterns"), "smsPatterns")) {
                Map<String, Object> p = asObject(item, "pattern");
                Map<String, Object> cp = new LinkedHashMap<>();
                if (p.get("comment") != null) cp.put("comment", p.get("comment"));
                cp.put("operationType", p.get("operationType"));
                cp.put("regexp", p.get("regexp"));
                if (p.get("fixedCardCode") != null) cp.put("fixedCardCode", p.get("fixedCardCode"));
                if (p.get("fixedCardCodeFrom") != null) cp.put("fixedCardCodeFrom", p.get("fixedCardCodeFrom"));
                cleanPatterns.add(cp);
            }
            cleanBank.put("smsPatterns", cleanPatterns);
            banksOut.add(cleanBank);
        }

        String moscowVersion = ZonedDateTime.now(ZoneId.of("Europe/Moscow"))
            .format(DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss"));
        Map<String, Object> dist = new LinkedHashMap<>();
        dist.put("format", 2);
        dist.put("version", moscowVersion);
        dist.put("cardTypes", new ArrayList<>());
        dist.put("smsCurrencies", smsCurrencies);
        dist.put("banks", banksOut);

        String json = JsonWriter.write(dist, 0) + "\n";
        Path rootOutFile = root.resolve("sms_templates.json");
        Files.writeString(rootOutFile, json, StandardCharsets.UTF_8);
        Path distDir = root.resolve("dist");
        Files.createDirectories(distDir);
        Path outFile = distDir.resolve("sms_templates.json");
        Files.writeString(outFile, json, StandardCharsets.UTF_8);
        System.out.println("Built " + rootOutFile + " and " + outFile + " (" + banksOut.size() + " banks, version " + moscowVersion + ").");
    }

    private static MatchOutcome matchFirst(List<CompiledRule> rules, String input, Map<String, String> currencies) {
        for (CompiledRule rule : rules) {
            NamedMatch m = rule.pattern.match(input, MAX_REGEX_STEPS);
            if (m == null) continue;
            if ("ignore".equals(rule.operationType)) {
                return new MatchOutcome("ignore", null, null, null, null, null, null);
            }
            Double val = parseAmount(m.group("VALUE"));
            if (val == null) continue;
            String rawCur = m.group("VALUE_CURRENCY");
            String resolvedCur = null;
            if (rawCur != null) {
                String marker = rawCur.trim().toUpperCase(Locale.ROOT);
                resolvedCur = currencies.get(marker);
                if (resolvedCur == null && isIsoCurrencyCode(marker)) resolvedCur = marker;
            }
            String card = rule.fixedCardCode != null ? rule.fixedCardCode : m.group("CARD_CODE");
            String cardFrom = rule.fixedCardCodeFrom != null ? rule.fixedCardCodeFrom : m.group("CARD_CODE_FROM");
            String seller = m.group("SELLER");
            if (seller != null) seller = seller.trim().replaceAll("\\s+", " ");
            Double balance = parseAmount(m.group("BALANCE"));
            return new MatchOutcome(rule.operationType, val, resolvedCur, card, cardFrom, seller, balance);
        }
        return null;
    }

    private static boolean isIsoCurrencyCode(String marker) {
        if (marker == null || marker.length() != 3) return false;
        try {
            Currency.getInstance(marker);
            return true;
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    private static Double parseAmount(String raw) {
        if (raw == null || raw.isBlank()) return null;
        String clean = raw.replace("\u00A0", "").replace(" ", "").replace(',', '.');
        try {
            return Double.parseDouble(clean);
        } catch (NumberFormatException e) {
            return null;
        }
    }

    private static Map<String, String> loadCurrencyMap(Path file) throws IOException {
        Map<String, Object> root = asObject(JsonParser.parse(Files.readString(file, StandardCharsets.UTF_8)), "currencies.json");
        Map<String, String> map = new HashMap<>();
        for (Object item : asArray(root.get("smsCurrencies"), "smsCurrencies")) {
            Map<String, Object> c = asObject(item, "currency");
            String marker = asString(c.get("marker"));
            String code3 = asString(c.get("code3"));
            if (marker != null && code3 != null) {
                map.put(marker.trim().toUpperCase(Locale.ROOT), code3.trim().toUpperCase(Locale.ROOT));
            }
        }
        return map;
    }

    private static List<Path> listBankFiles(Path banksDir) throws IOException {
        if (!Files.isDirectory(banksDir)) return List.of();
        try (var stream = Files.list(banksDir)) {
            return stream.filter(p -> p.toString().endsWith(".json")).sorted().toList();
        }
    }

    private record CompiledRule(String operationType, NamedPattern pattern, String fixedCardCode, String fixedCardCodeFrom) {}
    private record MatchOutcome(String operationType, Double value, String valueCurrency, String cardCode, String cardCodeFrom, String seller, Double balance) {}
    private static final class StepLimitExceeded extends RuntimeException {}

    private static final class BoundedChars implements CharSequence {
        private final CharSequence delegate;
        private int remaining;
        BoundedChars(CharSequence delegate, int limit) { this.delegate = delegate; this.remaining = limit; }
        @Override public int length() { return delegate.length(); }
        @Override public char charAt(int i) {
            if (--remaining < 0) throw new StepLimitExceeded();
            return delegate.charAt(i);
        }
        @Override public CharSequence subSequence(int start, int end) {
            return new BoundedChars(delegate.subSequence(start, end), remaining);
        }
        @Override public String toString() { return delegate.toString(); }
    }

    private static final class NamedMatch {
        private final Matcher matcher;
        private final Map<String, List<Integer>> groups;
        NamedMatch(Matcher matcher, Map<String, List<Integer>> groups) { this.matcher = matcher; this.groups = groups; }
        String group(String name) {
            List<Integer> indices = groups.get(name);
            if (indices == null) return null;
            for (int idx : indices) {
                String v = matcher.group(idx);
                if (v != null) return v;
            }
            return null;
        }
    }

    private static final class NamedPattern {
        private final Pattern delegate;
        private final Map<String, List<Integer>> groups;
        private NamedPattern(Pattern delegate, Map<String, List<Integer>> groups) { this.delegate = delegate; this.groups = groups; }

        NamedMatch match(String input, int maxSteps) {
            Matcher m = delegate.matcher(new BoundedChars(input, maxSteps));
            return m.matches() ? new NamedMatch(m, groups) : null;
        }

        static NamedPattern compile(String regex, int flags) {
            StringBuilder out = new StringBuilder(regex.length());
            Map<String, List<Integer>> groups = new LinkedHashMap<>();
            int groupIdx = 0;
            boolean inClass = false;
            boolean inQuote = false;
            for (int i = 0; i < regex.length(); ) {
                char c = regex.charAt(i);
                if (inQuote) {
                    if (c == '\\' && i + 1 < regex.length() && regex.charAt(i + 1) == 'E') {
                        out.append("\\E"); inQuote = false; i += 2;
                    } else { out.append(c); i++; }
                    continue;
                }
                if (c == '\\') {
                    if (i + 1 < regex.length()) {
                        char n = regex.charAt(i + 1);
                        out.append(c).append(n);
                        if (n == 'Q') inQuote = true;
                        i += 2;
                    } else { out.append(c); i++; }
                    continue;
                }
                if (inClass) {
                    out.append(c);
                    if (c == ']') inClass = false;
                    i++;
                    continue;
                }
                if (c == '[') {
                    inClass = true; out.append(c); i++;
                    if (i < regex.length() && regex.charAt(i) == '^') { out.append('^'); i++; }
                    if (i < regex.length() && regex.charAt(i) == ']') { out.append(']'); i++; }
                    continue;
                }
                if (c == '(') {
                    if (i + 1 < regex.length() && regex.charAt(i + 1) == '?') {
                        if (i + 2 < regex.length() && regex.charAt(i + 2) == '<'
                            && i + 3 < regex.length() && regex.charAt(i + 3) != '=' && regex.charAt(i + 3) != '!') {
                            int close = regex.indexOf('>', i + 3);
                            if (close > i + 3) {
                                String name = regex.substring(i + 3, close);
                                groupIdx++;
                                groups.computeIfAbsent(name, k -> new ArrayList<>()).add(groupIdx);
                                out.append('(');
                                i = close + 1;
                                continue;
                            }
                        }
                        out.append('('); i++; continue;
                    }
                    groupIdx++; out.append('('); i++; continue;
                }
                out.append(c); i++;
            }
            return new NamedPattern(Pattern.compile(out.toString(), flags), groups);
        }
    }

    // Minimal RFC 8259 JSON parser & pretty printer (zero external deps).
    private static final class JsonParser {
        private final String s;
        private int p;
        private JsonParser(String s) { this.s = s.startsWith("\uFEFF") ? s.substring(1) : s; }
        static Object parse(String s) {
            JsonParser jp = new JsonParser(s);
            Object v = jp.value();
            jp.ws();
            if (jp.p != jp.s.length()) throw new IllegalArgumentException("Trailing JSON at " + jp.p);
            return v;
        }
        private void ws() { while (p < s.length() && Character.isWhitespace(s.charAt(p))) p++; }
        private Object value() {
            ws();
            if (p >= s.length()) throw new IllegalArgumentException("Unexpected EOF");
            return switch (s.charAt(p)) {
                case '{' -> obj();
                case '[' -> arr();
                case '"' -> str();
                case 't' -> { expect("true"); yield Boolean.TRUE; }
                case 'f' -> { expect("false"); yield Boolean.FALSE; }
                case 'n' -> { expect("null"); yield null; }
                default -> num();
            };
        }
        private Map<String, Object> obj() {
            p++; ws();
            Map<String, Object> map = new LinkedHashMap<>();
            if (p < s.length() && s.charAt(p) == '}') { p++; return map; }
            while (true) {
                ws(); String k = str(); ws();
                if (s.charAt(p++) != ':') throw new IllegalArgumentException("Expected ':' at " + p);
                map.put(k, value()); ws();
                char c = s.charAt(p++);
                if (c == '}') return map;
                if (c != ',') throw new IllegalArgumentException("Expected ',' or '}' at " + p);
            }
        }
        private List<Object> arr() {
            p++; ws();
            List<Object> list = new ArrayList<>();
            if (p < s.length() && s.charAt(p) == ']') { p++; return list; }
            while (true) {
                list.add(value()); ws();
                char c = s.charAt(p++);
                if (c == ']') return list;
                if (c != ',') throw new IllegalArgumentException("Expected ',' or ']' at " + p);
            }
        }
        private String str() {
            if (s.charAt(p++) != '"') throw new IllegalArgumentException("Expected '\"' at " + p);
            StringBuilder sb = new StringBuilder();
            while (p < s.length()) {
                char c = s.charAt(p++);
                if (c == '"') return sb.toString();
                if (c == '\\') {
                    char e = s.charAt(p++);
                    switch (e) {
                        case '"', '\\', '/' -> sb.append(e);
                        case 'b' -> sb.append('\b');
                        case 'f' -> sb.append('\f');
                        case 'n' -> sb.append('\n');
                        case 'r' -> sb.append('\r');
                        case 't' -> sb.append('\t');
                        case 'u' -> {
                            sb.append((char) Integer.parseInt(s.substring(p, p + 4), 16));
                            p += 4;
                        }
                        default -> throw new IllegalArgumentException("Invalid escape \\" + e);
                    }
                } else {
                    sb.append(c);
                }
            }
            throw new IllegalArgumentException("Unterminated string");
        }
        private Number num() {
            int start = p;
            if (s.charAt(p) == '-') p++;
            while (p < s.length() && Character.isDigit(s.charAt(p))) p++;
            boolean fp = false;
            if (p < s.length() && s.charAt(p) == '.') { fp = true; p++; while (p < s.length() && Character.isDigit(s.charAt(p))) p++; }
            if (p < s.length() && (s.charAt(p) == 'e' || s.charAt(p) == 'E')) {
                fp = true; p++;
                if (p < s.length() && (s.charAt(p) == '+' || s.charAt(p) == '-')) p++;
                while (p < s.length() && Character.isDigit(s.charAt(p))) p++;
            }
            String token = s.substring(start, p);
            return fp ? Double.parseDouble(token) : Long.parseLong(token);
        }
        private void expect(String lit) {
            if (!s.startsWith(lit, p)) throw new IllegalArgumentException("Expected " + lit + " at " + p);
            p += lit.length();
        }
    }

    private static final class JsonWriter {
        static String write(Object v, int indent) {
            if (v == null) return "null";
            if (v instanceof Boolean || v instanceof Number) return v.toString();
            if (v instanceof String s) return quote(s);
            String pad = "  ".repeat(indent);
            String inner = "  ".repeat(indent + 1);
            if (v instanceof List<?> list) {
                if (list.isEmpty()) return "[]";
                StringBuilder sb = new StringBuilder("[\n");
                for (int i = 0; i < list.size(); i++) {
                    sb.append(inner).append(write(list.get(i), indent + 1));
                    if (i + 1 < list.size()) sb.append(',');
                    sb.append('\n');
                }
                return sb.append(pad).append(']').toString();
            }
            if (v instanceof Map<?, ?> map) {
                if (map.isEmpty()) return "{}";
                StringBuilder sb = new StringBuilder("{\n");
                int i = 0;
                for (var e : map.entrySet()) {
                    sb.append(inner).append(quote(e.getKey().toString())).append(": ").append(write(e.getValue(), indent + 1));
                    if (++i < map.size()) sb.append(',');
                    sb.append('\n');
                }
                return sb.append(pad).append('}').toString();
            }
            throw new IllegalArgumentException("Unsupported type: " + v.getClass());
        }
        private static String quote(String s) {
            StringBuilder sb = new StringBuilder("\"");
            for (int i = 0; i < s.length(); i++) {
                char c = s.charAt(i);
                switch (c) {
                    case '"' -> sb.append("\\\"");
                    case '\\' -> sb.append("\\\\");
                    case '\b' -> sb.append("\\b");
                    case '\f' -> sb.append("\\f");
                    case '\n' -> sb.append("\\n");
                    case '\r' -> sb.append("\\r");
                    case '\t' -> sb.append("\\t");
                    default -> {
                        if (c < 0x20) sb.append(String.format("\\u%04x", (int) c));
                        else sb.append(c);
                    }
                }
            }
            return sb.append('"').toString();
        }
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> asObject(Object o, String name) {
        if (o instanceof Map<?, ?> m) return (Map<String, Object>) m;
        throw new IllegalArgumentException(name + " must be a JSON object");
    }
    @SuppressWarnings("unchecked")
    private static List<Object> asArray(Object o, String name) {
        if (o instanceof List<?> l) return (List<Object>) l;
        throw new IllegalArgumentException(name + " must be a JSON array");
    }
    private static String asString(Object o) { return o == null ? null : o.toString(); }
    private static Double asDouble(Object o) { return o instanceof Number n ? n.doubleValue() : Double.parseDouble(o.toString()); }
}
