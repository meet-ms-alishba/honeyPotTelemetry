package honeypotLab;

import honeypotLab.model.*;

import java.io.*;
import java.util.ArrayList;

public class Main {
    public static void main(String[] args) {
        honeypotServices ssh =new sshHoneypot();  //goin to aggregate
        honeypotServices ftp = new FTPhoneypot();
        honeypotServices web = new webHoneypot();

        ArrayList<honeypotServices> services = new ArrayList<>();
        services.add(ssh);
        services.add(ftp);
        services.add(web);
        for(honeypotServices service: services){
            service.displayInfo();
        }
        logProcessor processor = new logProcessor(services);  //here parametrized constructor will call
        processor.readLogs("src/honeypotLab/model/honeypot_logs.txt");
    }
}
