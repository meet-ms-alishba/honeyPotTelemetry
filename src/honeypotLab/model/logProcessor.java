package honeypotLab.model;

import java.io.BufferedReader;
import java.io.FileReader;
import java.io.IOException;
import java.util.ArrayList;

public class logProcessor {
    private ArrayList<honeypotServices> services;
    private ArrayList<attackSession> sessions;
    private int sessionCount = 1;

    public logProcessor() {
        services = new ArrayList<>();
        services.add(new sshHoneypot());
        services.add(new FTPhoneypot());
        services.add(new webHoneypot());
        sessions = new ArrayList<>();
    }

    public logProcessor(ArrayList<honeypotServices> services) {
        if (services == null || services.isEmpty()) {
            this.services = new ArrayList<>();
            this.services.add(new sshHoneypot());
            this.services.add(new FTPhoneypot());
            this.services.add(new webHoneypot());
        } else {
            this.services = services;
        }
        this.sessions = new ArrayList<>();
    }

    public ArrayList<attackSession> processLogs(String filePath) {
        sessions.clear();
        sessionCount = 1;

        try (BufferedReader read = new BufferedReader(new FileReader(filePath))) {
            String line;
            while ((line = read.readLine()) != null) {
                if (line.trim().isEmpty()) {
                    continue;
                }

                String[] parts = line.split(",", 3);
                if (parts.length < 3) {
                    continue;
                }

                String ip = parts[0].trim();
                String protocol = parts[1].trim();
                String rawInput = parts[2].trim();

                honeypotServices service = findServices(protocol);
                if (service == null) {
                    System.out.println("Unknown protocol: " + protocol);
                    continue;
                }

                RiskEvaluator evaluator = service;
                int risk = evaluator.evaluateRisk(rawInput);
                attackSession session = getOrCreateActiveSession(ip, service.getServiceName());
                if (!session.recordAttempts(rawInput, risk)) {
                    attackSession overflowSession = createNewSession(ip, service.getServiceName());
                    overflowSession.recordAttempts(rawInput, risk);
                }
            }
        } catch (IOException e) {
            System.out.println("Error reading file: " + e.getMessage());
        }

        return sessions;
    }

    public void readLogs(String filepath) {
        processLogs(filepath);
    }

    public ArrayList<attackSession> getSessions() {
        return sessions;
    }

    private honeypotServices findServices(String protocol) {
        if (protocol == null) {
            return null;
        }
        for (honeypotServices service : services) {
            if (service.getServiceName().equalsIgnoreCase(protocol.trim())) {
                return service;
            }
        }
        return null;
    }

    private attackSession getOrCreateActiveSession(String ip, String serviceName) {
        for (int i = sessions.size() - 1; i >= 0; i--) {
            attackSession s = sessions.get(i);      //aggregate
            if (s.getSourceIp().equals(ip)
                    && s.getServiceId().equalsIgnoreCase(serviceName)
                    && s.isActive()) {
                return s;
            }
        }
        return createNewSession(ip, serviceName);
    }

    private attackSession createNewSession(String ip, String serviceName) {
        String id = "SES-" + (sessionCount++);
        attackSession newSession = new attackSession(id, ip, serviceName);
        sessions.add(newSession);
        return newSession;
    }
}