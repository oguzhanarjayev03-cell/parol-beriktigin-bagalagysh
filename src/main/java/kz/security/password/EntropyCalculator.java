package kz.security.password;

public class EntropyCalculator {

    /**
     * Парольдің таңбалар жиынтығына (алфавит көлеміне) қарай log2 энтропиясын есептейді.
     * Формула: E = L * log2(N), мұндағы L - пароль ұзындығы, N - бірегей таңбалар пулы.
     */
    public double calculateEntropy(String password) {
        if (password == null || password.isEmpty()) {
            return 0.0;
        }

        int poolSize = getCharacterPoolSize(password);
        if (poolSize == 0) {
            return 0.0;
        }

        double entropy = password.length() * (Math.log(poolSize) / Math.log(2));
        return Math.round(entropy * 100.0) / 100.0;
    }

    /**
     * Пароль құрамындағы таңба түрлеріне байланысты алфавит көлемін (N) анықтайды.
     */
    public int getCharacterPoolSize(String password) {
        boolean hasLower = false;
        boolean hasUpper = false;
        boolean hasDigit = false;
        boolean hasSpecial = false;

        for (char c : password.toCharArray()) {
            if (Character.isLowerCase(c)) {
                hasLower = true;
            } else if (Character.isUpperCase(c)) {
                hasUpper = true;
            } else if (Character.isDigit(c)) {
                hasDigit = true;
            } else {
                hasSpecial = true;
            }
        }

        int poolSize = 0;
        if (hasLower) poolSize += 26;
        if (hasUpper) poolSize += 26;
        if (hasDigit) poolSize += 10;
        if (hasSpecial) poolSize += 32;

        return poolSize;
    }
}