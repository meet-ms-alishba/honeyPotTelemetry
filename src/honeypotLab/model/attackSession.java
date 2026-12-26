package honeypotLab.model;
//composition b/w session and commands

import java.util.ArrayList;

public class attackSession {
    public static final int max_commands = 3;
    private String sessionId;
    private String sourceIp;
    private String serviceId;
    private final ArrayList<CommandAttempts> attempts;
    private boolean active;

    public attackSession(String sessionId, String sourceIp, String serviceId) {
        this.sessionId = sessionId;
        this.sourceIp = sourceIp;
        this.serviceId = serviceId;
        this.attempts = new ArrayList<CommandAttempts>();
        this.active = false;
    }

    //return true if command added and false whn session ful
    public boolean recordAttempts(String rawInput, int riskWeight) {
        if (!active || attempts.size() >= max_commands) {
            this.active = false;
            return false;
        }
        attempts.add(new CommandAttempts(rawInput, riskWeight));
        if (attempts.size() == max_commands) {
            this.active = false;
        }
        return true;
    }

    public int getAttemptsCount() {
        return attempts.size();
    }

    public int getTotalRisk() {
        int total = 0;
        for (int i = 0; i < attempts.size(); i++) {
            total += attempts.get(i).getRiskWeight();
        }
        return total;
    }

    public String getSessionId() {
        return sessionId;
    }

    public String getSourceIp() {
        return sourceIp;
    }

    public String getServiceId() {
        return serviceId;
    }

    public boolean isActive() {
        return active;
    }

    public CommandAttempts getAttemptAt(int index) {
        if (index >= 0 && index < attempts.size()) {
            return attempts.get(index);
        }
        return null;
    }

    public void displayInfo() {
        System.out.println("Session ID : " + sessionId);
        System.out.println("Source IP  : " + sourceIp);
        System.out.println("Service    : " + serviceId);
        System.out.println("Active     : " + active);
        System.out.println("Commands   : " + attempts.size() + "/" + max_commands);
        System.out.println("Total Risk : " + getTotalRisk());

        for (int i = 0; i < attempts.size(); i++) {
            attempts.get(i).displayInfo();
        }
    }
}

