package honeypotLab;

import honeypotLab.model.*;

import java.io.*;
import java.util.ArrayList;

public class Main {
    public static void main(String[] args) {
        honeypotServices ssh =new sshHoneypot();  //polymorphic runtime dispatch (choosing service)
        honeypotServices ftp = new FTPhoneypot();
        honeypotServices web = new webHoneypot();

        ArrayList<honeypotServices> services = new ArrayList<>();
        services.add(ssh);
        services.add(ftp);
        services.add(web);
        for(honeypotServices service: services){
            service.displayInfo();
        }
        System.out.println("Grouped Attack Session data");
        logProcessor processor = new logProcessor(services);  //here parametrized constructor will call
        ArrayList<attackSession> sessions = processor.processLogs("src/honeypotLab/model/honeypot_logs.txt");
        int totalRecordCommands = 0;
        for(int i =0; i<sessions.size();i++){    //our real pipeline is in processlogs where its reading data from honeypot logs and create a grouped sessions for commands and perform operations like finding service and evaluate risk
            attackSession session = sessions.get(i);
            session.displayInfo();
            totalRecordCommands += session.getAttemptsCount();
        }
        System.out.println("Total recorded commands: " +totalRecordCommands);
        TelemetryReport report = new TelemetryReport(sessions);
        report.printReport();
    }
}
