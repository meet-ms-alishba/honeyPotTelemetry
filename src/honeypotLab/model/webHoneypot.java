package honeypotLab.model;

public class webHoneypot extends honeypotServices {
    public webHoneypot() {
        super("WEB", 80);
    }

    @Override
    public int evaluateRisk(String rawInput) {
        if (rawInput == null || rawInput.isEmpty()) {
            return 0;
        }
        String req = rawInput.toLowerCase();

        if (req.contains("../") || req.contains("etc/shadow")) {
            return 50;
        }
        if (req.contains("' or ") || req.contains("union select") || req.contains("1=1")) {
            return 45;
        }
        if (req.contains("/admin") || req.contains("robots.txt")) {
            return 15;
        }
        return super.evaluateRisk(rawInput);
    }

    @Override
    public void displayInfo() {
        System.out.println("[WEB Honeypot] Port: " + getDefaultPort() + " | HTTP Probe Telemetry");
    }
}
