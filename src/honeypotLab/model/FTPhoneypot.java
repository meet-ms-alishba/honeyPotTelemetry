package honeypotLab.model;

public class FTPhoneypot extends honeypotServices {
    public FTPhoneypot() {
        super("FTP", 21);
    }

    @Override
    public int evaluateRisk(String rawInput) {
        if (rawInput == null || rawInput.isEmpty())
            return 0;
        String cmd = rawInput.toLowerCase();
        if (cmd.contains("RETR") || cmd.contains(".SQL") || cmd.contains(".GZ") || cmd.contains("BACKUP"))
            return 45;
        if (cmd.contains("LIST") || cmd.contains("NLST"))
            return 20;
        if (cmd.contains("ANONYMOUSE") || cmd.contains("USER"))
            return 10;
        return super.evaluateRisk(rawInput);
    }

    @Override
    public void displayInfo() {
        System.out.println("[FTP Honeypot] Port: " + getDefaultPort() + " | File Transfer Telemetry");
    }
}
