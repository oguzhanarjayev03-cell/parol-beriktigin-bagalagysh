package kz.security.password;

import java.io.BufferedReader;
import java.io.FileReader;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.HashSet;
import java.util.Set;

/**
 * CSV файлынан жиі қолданылатын әлсіз парольдерді оқып, HashSet коллекциясында сақтайтын класс.
 */
public class CommonPasswordChecker {

    private final Set<String> commonPasswords;

    public CommonPasswordChecker(String filePath) {
        this.commonPasswords = new HashSet<>();
        loadPasswordsFromCsv(filePath);
    }

    private void loadPasswordsFromCsv(String filePath) {
        try (BufferedReader reader = new BufferedReader(new FileReader(filePath, StandardCharsets.UTF_8))) {
            String line;
            boolean isHeader = true;
            while ((line = reader.readLine()) != null) {
                if (isHeader) {
                    isHeader = false;
                    continue;
                }
                String[] parts = line.split(",");
                if (parts.length > 0 && !parts[0].trim().isEmpty()) {
                    commonPasswords.add(parts[0].trim().toLowerCase());
                }
            }
        } catch (IOException e) {
            System.err.println("Ескерту: CSV файлын оқу мүмкін болмады (" + filePath + "): " + e.getMessage());
        }
    }

    /**
     * Парольдің жиі кездесетін әлсіз парольдер тізімінде бар-жоғын O(1) уақытта тексереді.
     */
    public boolean isCommon(String password) {
        if (password == null || password.isEmpty()) {
            return false;
        }
        return commonPasswords.contains(password.trim().toLowerCase());
    }

    public int getLoadedCount() {
        return commonPasswords.size();
    }
}