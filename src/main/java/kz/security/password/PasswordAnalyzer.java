package kz.security.password;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

/**
 * Парольдің беріктігін энтропия, regex ережелері және жиі парольдер базасы арқылы талдайтын негізгі класс.
 */
public class PasswordAnalyzer {

    private static final Pattern LOWERCASE_PATTERN = Pattern.compile("[a-z]");
    private static final Pattern UPPERCASE_PATTERN = Pattern.compile("[A-Z]");
    private static final Pattern DIGIT_PATTERN = Pattern.compile("[0-9]");
    private static final Pattern SPECIAL_PATTERN = Pattern.compile("[^a-zA-Z0-9]");

    private final EntropyCalculator entropyCalculator;
    private final CommonPasswordChecker commonChecker;

    public PasswordAnalyzer(EntropyCalculator entropyCalculator, CommonPasswordChecker commonChecker) {
        this.entropyCalculator = entropyCalculator;
        this.commonChecker = commonChecker;
    }

    public AnalysisResult analyze(String password) throws InvalidPasswordException {
        if (password == null || password.isBlank()) {
            throw new InvalidPasswordException("Пароль бос болмауы керек!");
        }

        int length = password.length();
        int poolSize = entropyCalculator.getCharacterPoolSize(password);
        double entropy = entropyCalculator.calculateEntropy(password);
        boolean isCommon = commonChecker.isCommon(password);

        boolean hasLower = LOWERCASE_PATTERN.matcher(password).find();
        boolean hasUpper = UPPERCASE_PATTERN.matcher(password).find();
        boolean hasDigit = DIGIT_PATTERN.matcher(password).find();
        boolean hasSpecial = SPECIAL_PATTERN.matcher(password).find();

        List<String> recommendations = new ArrayList<>();
        if (isCommon) {
            recommendations.add("Бұл пароль ең жиі қолданылатын әлсіз парольдер тізімінде бар — дереу өзгертіңіз!");
        }
        if (length < 12) {
            recommendations.add("Пароль ұзындығын кемінде 12 таңбаға дейін арттырыңыз.");
        }
        if (!hasLower) {
            recommendations.add("Кіші латын әріптерін (a-z) қосыңыз.");
        }
        if (!hasUpper) {
            recommendations.add("Үлкен латын әріптерін (A-Z) қосыңыз.");
        }
        if (!hasDigit) {
            recommendations.add("Кемінде бір сан (0-9) қосыңыз.");
        }
        if (!hasSpecial) {
            recommendations.add("Арнайы таңбаларды (!@#$%^&*) қосыңыз.");
        }

        String strengthLevel = determineStrengthLevel(entropy, isCommon);

        if (recommendations.isEmpty()) {
            recommendations.add("Пароль барлық қауіпсіздік талаптарына сай келеді.");
        }

        return new AnalysisResult(length, poolSize, entropy, isCommon, strengthLevel, recommendations);
    }

    private String determineStrengthLevel(double entropy, boolean isCommon) {
        if (isCommon || entropy < 35.0) {
            return "ӨТЕ ӘЛСІЗ (Very Weak)";
        } else if (entropy < 55.0) {
            return "ӘЛСІЗ (Weak)";
        } else if (entropy < 75.0) {
            return "ОРТАША (Medium)";
        } else {
            return "КҮШТІ (Strong)";
        }
    }
}