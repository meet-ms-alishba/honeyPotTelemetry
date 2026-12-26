package honeypotLab;
import honeypotLab.model.attackSession;
import java.io.*;
import java.util.ArrayList;
public class Main{
    public static void main(String[] args) {
        String file = "honeypot_logs.txt";
        ArrayList<attackSession> session = new ArrayList<attackSession>();
        int sessionCount = 1;
        try(BufferedReader reader = new BufferedReader(new FileReader(file))){
            String line;
            while((line=reader.readLine())!=null){
                line = line.trim();
                if(line.isEmpty()){
                    continue;
                }
                String[] parts = line.split(",");
                if(parts.length<3){
                    System.out.println("Skip malformed lines: " +line);
                    continue;
                }
                String ip = parts[0].trim();
                String service = parts[1].trim();
                String command = parts[2].trim();

                }
            }
        }
    }
}