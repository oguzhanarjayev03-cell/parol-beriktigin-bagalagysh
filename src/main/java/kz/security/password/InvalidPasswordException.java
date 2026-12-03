package kz.security.password;

/**
 * Бос немесе жарамсыз форматтағы пароль енгізілгенде лақтырылатын арнайы ерекшелік (Exception).
 */
public class InvalidPasswordException extends Exception {

    public InvalidPasswordException(String message) {
        super(message);
    }
}