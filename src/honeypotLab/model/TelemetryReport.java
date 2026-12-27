package honeypotLab.model;

import java.util.ArrayList;

public class TelemetryReport {
    private final ArrayList<attackSession> sessions;

    public TelemetryReport(ArrayList<attackSession> sessions) {
        if (sessions == null) {
            this.sessions = new ArrayList<>();
        } else {
            this.sessions = sessions;
        }
    }

    public int getTotalCommands() {
        int total = 0;
        for (int i = 0; i < sessions.size(); i++) {
            total += sessions.get(i).getAttemptsCount();
        }
        return total;
    }

    public int getTotalRisk() {
        int total = 0;
        for (int i = 0; i < sessions.size(); i++) {
            total += sessions.get(i).getTotalRisk();
        }
        return total;
    }

    public attackSession findHighestRiskSession() {
        if (sessions.isEmpty()) {
            return null;
        }
        attackSession highest = sessions.get(0);
        for (int i = 1; i < sessions.size(); i++) {
            attackSession current = sessions.get(i);
            if (current.getTotalRisk() > highest.getTotalRisk()) {
                highest = current;
            }
        }
        return highest;
    }

    private int sumRiskByService(String serviceName) {
        int sum = 0;
        for (int i = 0; i < sessions.size(); i++) {
            attackSession s = sessions.get(i);
            if (s.getServiceId().equalsIgnoreCase(serviceName)) {
                sum += s.getTotalRisk();
            }
        }
        return sum;
    }

    private int countSessionsByService(String serviceName) {
        int count = 0;
        for (int i = 0; i < sessions.size(); i++) {
            if (sessions.get(i).getServiceId().equalsIgnoreCase(serviceName)) {
                count++;
            }
        }
        return count;
    }

    private int sumRiskByIp(String ip) {
        int sum = 0;
        for (int i = 0; i < sessions.size(); i++) {
            attackSession s = sessions.get(i);
            if (s.getSourceIp().equals(ip)) {
                sum += s.getTotalRisk();
            }
        }
        return sum;
    }

    public void printReport() {
        System.out.println("************** TELEMETRY REPORT **************");
        if (sessions.isEmpty()) {
            System.out.println("No attack sessions recorded.");
            System.out.println("*******************************************");
            return;
        }

        System.out.println("Total Sessions  : " + sessions.size());
        System.out.println("Total Commands  : " + getTotalCommands());
        System.out.println("Cumulative Risk : " + getTotalRisk());

        attackSession highest = findHighestRiskSession();
        if (highest != null) {
            System.out.println("Highest Risk    : " + highest.getSessionId()
                    + " (" + highest.getSourceIp() + " | " + highest.getServiceId()
                    + " | Risk: " + highest.getTotalRisk() + ")");
        }

        System.out.println(" Service Breakdown ");
        String[] services = {"SSH", "FTP", "WEB"};
        for (int i = 0; i < services.length; i++) {
            String name = services[i];
            System.out.println(name + " -> Sessions: " + countSessionsByService(name)
                    + " | Total Risk: " + sumRiskByService(name));
        }

        System.out.println("Per-IP Combined Risk ");
        ArrayList<String> uniqueIps = new ArrayList<>();
        for (int i = 0; i < sessions.size(); i++) {
            String ip = sessions.get(i).getSourceIp();
            if (!uniqueIps.contains(ip)) {
                uniqueIps.add(ip);
            }
        }
        for (int i = 0; i < uniqueIps.size(); i++) {
            String ip = uniqueIps.get(i);
            System.out.println(ip + "  Total Risk: " + sumRiskByIp(ip));
        }
    }
}
