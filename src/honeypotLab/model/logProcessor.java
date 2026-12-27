package honeypotLab.model;

import java.io.BufferedReader;
import java.io.FileReader;
import java.io.IOException;
import java.util.ArrayList;

public class logProcessor {
    private ArrayList<honeypotServices> services;

    public logProcessor() {
        services = new ArrayList<>();
        services.add(new sshHoneypot());  //default construtor for no fallback
        services.add(new FTPhoneypot());
        services.add(new webHoneypot());
    }
    public logProcessor(ArrayList<honeypotServices> services){
        if(services ==null || services.isEmpty()){
            this.services = new ArrayList<>();
            this.services.add(new sshHoneypot());  //parametrized constructor which will take commands from honeypot logs
            this.services.add(new FTPhoneypot());
            this.services.add(new webHoneypot());
        } else {
            this.services = services;
        }
    }

    public void readLogs(String filepath) {
        try (BufferedReader read = new BufferedReader(new FileReader(filepath))) {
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
                System.out.println("IP: " + ip + "| Protocol: " + protocol + " | cmd: " + rawInput);
                honeypotServices service = findServices(protocol);     //runtime dispatch (polymorphism) to get protocol service
                if (services == null) {
                    System.out.println("Unknown protocol: " + protocol);
                    continue;
                }
                int risk = service.evaluateRisk(rawInput);
                System.out.println("IP: " + ip + " | service: " + service.getServiceName() + "Risk: " + risk);
            }
        } catch (IOException e) {
            System.out.println("Error reading file: " + e.getMessage());
        }
    }

    private honeypotServices findServices(String protocol) {
        if (protocol == null) {
            return null;
        }
        for (honeypotServices service : services) {
            if (service.getServiceName().equalsIgnoreCase(protocol.trim()))
                return service;
        }
        return null;
    }
}
