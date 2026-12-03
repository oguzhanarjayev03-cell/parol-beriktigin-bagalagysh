package kz.security.password;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import java.awt.Desktop;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Scanner;

public class Main {

    private static PasswordAnalyzer analyzer;

    public static void main(String[] args) throws IOException {
        EntropyCalculator entropyCalculator = new EntropyCalculator();
        CommonPasswordChecker commonChecker = new CommonPasswordChecker("data/common-passwords.csv");
        analyzer = new PasswordAnalyzer(entropyCalculator, commonChecker);

        String envPort = System.getenv("PORT");
        int port = (envPort != null && !envPort.isEmpty()) ? Integer.parseInt(envPort) : 9095;
        HttpServer server = HttpServer.create(new InetSocketAddress("0.0.0.0", port), 0);
        server.createContext("/", Main::handleWebRequest);
        server.setExecutor(null);
        server.start();

        String url = "http://127.0.0.1:" + port;
        System.out.println("====================================================");
        System.out.println("Веб-қосымша іске қосылды: " + url);
        System.out.println("Сөздіктен жүктелген әлсіз парольдер саны: " + commonChecker.getLoadedCount());
        System.out.println("====================================================");

        try {
            if (Desktop.isDesktopSupported()) {
                Desktop.getDesktop().browse(new URI(url));
            }
        } catch (Exception ignored) {
        }

        Scanner scanner = new Scanner(System.in, StandardCharsets.UTF_8);
        while (true) {
            System.out.print("\n[CLI] Тексеру үшін пароль енгізіңіз (немесе 'exit'): ");
            if (!scanner.hasNextLine()) break;
            String input = scanner.nextLine();
            if ("exit".equalsIgnoreCase(input.trim())) {
                System.out.println("Бағдарлама аяқталды.");
                server.stop(0);
                break;
            }
            try {
                AnalysisResult result = analyzer.analyze(input);
                System.out.println("-> " + result.getSummary());
                System.out.println("-> SHA-256 хэші: " + calculateSha256(input));
                System.out.println("-> Жиі парольдер тізімінде: " + (result.isCommon() ? "Иә (Қауіпті!)" : "Жоқ"));
                for (String rec : result.getRecommendations()) {
                    System.out.println("   * " + rec);
                }
            } catch (InvalidPasswordException e) {
                System.out.println("Қате: " + e.getMessage());
            }
        }
    }

    public static String calculateSha256(String input) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hashBytes = digest.digest(input.getBytes(StandardCharsets.UTF_8));
            StringBuilder hexString = new StringBuilder();
            for (byte b : hashBytes) {
                String hex = Integer.toHexString(0xff & b);
                if (hex.length() == 1) hexString.append('0');
                hexString.append(hex);
            }
            return hexString.toString();
        } catch (NoSuchAlgorithmException e) {
            return "SHA-256 қолжетімсіз";
        }
    }

    private static void handleWebRequest(HttpExchange exchange) throws IOException {
        String password = "";
        if ("POST".equalsIgnoreCase(exchange.getRequestMethod())) {
            String body = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            if (body.startsWith("password=")) {
                password = URLDecoder.decode(body.substring("password=".length()), StandardCharsets.UTF_8);
            }
        }

        String html = buildHtmlPage(password);
        byte[] bytes = html.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "text/html; charset=UTF-8");
        exchange.sendResponseHeaders(200, bytes.length);
        try (OutputStream os = exchange.getResponseBody()) {
            os.write(bytes);
        }
    }

    private static String buildHtmlPage(String password) {
        StringBuilder resultBlock = new StringBuilder();
        if (!password.isEmpty()) {
            try {
                AnalysisResult res = analyzer.analyze(password);
                String sha256 = calculateSha256(password);
                String badgeColor = "#ef4444";
                int percent = 25;
                if (res.getStrengthLevel().startsWith("ӘЛСІЗ")) {
                    badgeColor = "#f97316";
                    percent = 50;
                } else if (res.getStrengthLevel().startsWith("ОРТАША")) {
                    badgeColor = "#eab308";
                    percent = 75;
                } else if (res.getStrengthLevel().startsWith("КҮШТІ")) {
                    badgeColor = "#22c55e";
                    percent = 100;
                }

                resultBlock.append("<div class='result-card'>")
                        .append("<div class='level' style='color:").append(badgeColor).append("'>")
                        .append(res.getStrengthLevel()).append("</div>")
                        .append("<div class='bar-bg'><div class='bar-fill' style='width:")
                        .append(percent).append("%; background:").append(badgeColor).append("'></div></div>")
                        .append("<div class='metrics'>")
                        .append("<div><span>Ұзындығы:</span> <b>").append(res.getLength()).append(" таңба</b></div>")
                        .append("<div><span>Алфавит пулы (N):</span> <b>").append(res.getPoolSize()).append("</b></div>")
                        .append("<div><span>Энтропия (log₂):</span> <b>").append(res.getEntropy()).append(" бит</b></div>")
                        .append("<div><span>Сөздік базасында:</span> <b>")
                        .append(res.isCommon() ? "Бар (Әлсіз!)" : "Жоқ (Таза)").append("</b></div>")
                        .append("</div>")
                        .append("<div class='hash-box'><span>SHA-256 криптографиялық хэші:</span><code>")
                        .append(sha256).append("</code></div>")
                        .append("<h4>Ұсыныстар:</h4><ul>");
                for (String rec : res.getRecommendations()) {
                    resultBlock.append("<li>").append(escapeHtml(rec)).append("</li>");
                }
                resultBlock.append("</ul></div>");
            } catch (InvalidPasswordException e) {
                resultBlock.append("<div class='error'>").append(escapeHtml(e.getMessage())).append("</div>");
            }
        }

        String template = "<!DOCTYPE html>" +
                "<html lang='kk'><head><meta charset='UTF-8'>" +
                "<title>Пароль беріктігін бағалағыш</title>" +
                "<style>" +
                "body{font-family:'Segoe UI',sans-serif;background:#0f172a;color:#f8fafc;display:flex;justify-content:center;align-items:center;min-height:100vh;margin:0}" +
                ".container{background:#1e293b;padding:32px;border-radius:16px;width:100%;max-width:560px;box-shadow:0 20px 40px rgba(0,0,0,0.4)}" +
                "h1{margin-top:0;font-size:24px;color:#38bdf8;text-align:center}" +
                "p.sub{color:#94a3b8;font-size:14px;text-align:center;margin-bottom:24px}" +
                "form{display:flex;gap:10px}" +
                "input[type='text']{flex:1;padding:12px 14px;border-radius:8px;border:1px solid #334155;background:#0f172a;color:#fff;font-size:16px;outline:none}" +
                "button{padding:12px 20px;border:none;border-radius:8px;background:#0284c7;color:#fff;font-weight:bold;font-size:15px;cursor:pointer}" +
                ".result-card{margin-top:24px;background:#0f172a;padding:20px;border-radius:12px}" +
                ".level{font-size:20px;font-weight:bold;margin-bottom:10px}" +
                ".bar-bg{background:#334155;height:10px;border-radius:6px;overflow:hidden;margin-bottom:16px}" +
                ".bar-fill{height:100%}" +
                ".metrics{display:grid;grid-template-columns:1fr 1fr;gap:10px;font-size:14px;color:#cbd5e1}" +
                ".hash-box{margin-top:14px;padding:10px;background:#1e293b;border-radius:8px;font-size:12px}" +
                ".hash-box span{display:block;color:#94a3b8;margin-bottom:4px}" +
                ".hash-box code{color:#38bdf8;word-break:break-all;font-family:monospace}" +
                "h4{margin:16px 0 8px;color:#38bdf8}" +
                "ul{margin:0;padding-left:20px;color:#e2e8f0;font-size:14px;line-height:1.6}" +
                ".note{margin-top:20px;font-size:12px;color:#64748b;text-align:center}" +
                "</style></head><body><div class='container'>" +
                "<h1>🔐 Пароль беріктігін бағалағыш</h1>" +
                "<p class='sub'>log₂ Шеннон энтропиясы, Regex, SHA-256 және сөздік талдауы</p>" +
                "<form method='POST' action='/'>" +
                "<input type='text' name='password' placeholder='Тексерілетін парольді енгізіңіз...' value='{{PASS}}' required autofocus>" +
                "<button type='submit'>Тексеру</button></form>{{RES}}" +
                "<div class='note'>⚠️ Оқу мақсатында жасалған. Парольдер еш жерде сақталмайды.</div>" +
                "</div></body></html>";

        return template.replace("{{PASS}}", escapeHtml(password))
                .replace("{{RES}}", resultBlock.toString());
    }

    private static String escapeHtml(String text) {
        if (text == null) return "";
        return text.replace("&", "&amp;")
                .replace("<", "&lt;")
                .replace(">", "&gt;")
                .replace("\"", "&quot;");
    }
}