package kz.security.password;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Пароль беріктігін бағалағыштың негізгі компоненттерін тексеретін JUnit 5 тесттері.
 */
class PasswordAnalyzerTest {

    private EntropyCalculator entropyCalculator;
    private CommonPasswordChecker commonChecker;
    private PasswordAnalyzer analyzer;

    @BeforeEach
    void setUp() {
        entropyCalculator = new EntropyCalculator();
        commonChecker = new CommonPasswordChecker("data/common-passwords.csv");
        analyzer = new PasswordAnalyzer(entropyCalculator, commonChecker);
    }

    @Test
    void testEntropyCalculationForStrongPassword() {
        double entropy = entropyCalculator.calculateEntropy("Almaty2026!@#");
        assertTrue(entropy > 75.0, "Күшті пароль энтропиясы 75 биттен жоғары болуы тиіс");
    }

    @Test
    void testCommonPasswordDetection() {
        assertTrue(commonChecker.isCommon("123456"), "123456 жиі парольдер тізімінде болуы тиіс");
        assertTrue(commonChecker.isCommon("qwerty"), "qwerty жиі парольдер тізімінде болуы тиіс");
        assertFalse(commonChecker.isCommon("Kx9#mP2$vL8@qR"), "Күрделі кездейсоқ пароль сөздікте болмауы тиіс");
    }

    @Test
    void testWeakPasswordAnalysis() throws InvalidPasswordException {
        AnalysisResult result = analyzer.analyze("123456");
        assertTrue(result.isCommon());
        assertEquals("ӨТЕ ӘЛСІЗ (Very Weak)", result.getStrengthLevel());
    }

    @Test
    void testStrongPasswordAnalysis() throws InvalidPasswordException {
        AnalysisResult result = analyzer.analyze("Almaty2026!@#");
        assertFalse(result.isCommon());
        assertEquals("КҮШТІ (Strong)", result.getStrengthLevel());
    }

    @Test
    void testEmptyPasswordThrowsException() {
        assertThrows(InvalidPasswordException.class, () -> analyzer.analyze("   "));
    }

    @Test
    void testSha256HashLength() {
        String hash = Main.calculateSha256("test1234");
        assertEquals(64, hash.length(), "SHA-256 хэші 64 таңбадан тұруы керек");
    }
}