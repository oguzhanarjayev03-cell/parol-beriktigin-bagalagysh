package kz.security.password;

import java.util.ArrayList;
import java.util.List;

/**
 * Парольді талдау нәтижесін сақтайтын ООП модель класы.
 */
public class AnalysisResult {
    private final int length;
    private final int poolSize;
    private final double entropy;
    private final boolean isCommon;
    private final String strengthLevel;
    private final List<String> recommendations;

    public AnalysisResult(int length, int poolSize, double entropy, boolean isCommon,
                          String strengthLevel, List<String> recommendations) {
        this.length = length;
        this.poolSize = poolSize;
        this.entropy = entropy;
        this.isCommon = isCommon;
        this.strengthLevel = strengthLevel;
        this.recommendations = new ArrayList<>(recommendations);
    }

    public int getLength() {
        return length;
    }

    public int getPoolSize() {
        return poolSize;
    }

    public double getEntropy() {
        return entropy;
    }

    public boolean isCommon() {
        return isCommon;
    }

    public String getStrengthLevel() {
        return strengthLevel;
    }

    public List<String> getRecommendations() {
        return new ArrayList<>(recommendations);
    }

    public String getSummary() {
        return String.format("Ұзындығы: %d | Энтропия: %.2f бит | Деңгейі: %s",
                length, entropy, strengthLevel);
    }
}