package honeypotLab.model;

public class FTPhoneypot extends honeypotServices {
    public FTPhoneypot() {
        super("FTP", 21);
    }

    @Override
    public int evaluateRisk(String rawInput) {
        if (rawInput == null || rawInput.isEmpty()) {
            return 0;
        }

        String cmd = rawInput.toLowerCase();
        int score;

        if (cmd.contains("stor") || cmd.contains("dele") || cmd.contains("mkd")) {
            score = 45;
        } else if (cmd.contains("retr") || cmd.contains("list") || cmd.contains("nlst")) {
            score = 25;
        } else if (cmd.contains("user") || cmd.contains("pass") || cmd.contains("auth")) {
            score = 15;
        } else {
            score = 10;   //base
        }

        if (isAuthAbuse(cmd)) {
            score += 30;
        }

        return score;
    }

    @Override
    public void displayInfo() {
        System.out.println("[FTP Honeypot] Port: " + getDefaultPort() + " | File Transfer Telemetry");
    }

    protected final boolean isAuthAbuse(String cmd) {
        String lower = cmd.toLowerCase();
        return lower.contains("anonymous") || lower.contains("user admin") || lower.contains("user root") || lower.contains("pass ");
    }
}
