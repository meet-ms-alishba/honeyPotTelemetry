package honeypotLab.model;

public class sshHoneypot extends honeypotServices {
    public sshHoneypot() {
        super("SSH", 22);
    }

    @Override
    public int evaluateRisk(String rawInput) {
        if (rawInput == null || rawInput.isEmpty()) {
            return 0;
        }

        String cmd = rawInput.toLowerCase();
        int score;

        if (cmd.contains("wget") || cmd.contains("curl") || cmd.contains("chmod")) {
            score = 50;
        } else if (cmd.contains("/etc/passwd") || cmd.contains("/etc/shadow") || cmd.contains("uname")) {
            score = 35;
        } else if (cmd.contains("login") || cmd.contains("root") || cmd.contains("admin")) {
            score = 15;
        } else {
            score = 10;   //else base score
        }

        if (isAuthAbuse(cmd)) {
            score += 35;
        }

        return score;
    }

    @Override
    public void displayInfo() {
        System.out.println("[SSH] HoneyPot Port: " + getDefaultPort() + " | Auth and shell Telemetry");
    }

    protected final boolean isAuthAbuse(String cmd) {  //kept it protected because in future if even subclass extends it will not override this func
        String lower = cmd.toLowerCase();
        return lower.contains("authorized_keys") || lower.contains("pam") || lower.contains("root@") || lower.contains("passwd");
    }
}
