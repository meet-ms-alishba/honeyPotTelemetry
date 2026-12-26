package honeypotLab.model;

public class sshHoneypot extends honeypotServices{
    public sshHoneypot(){
        super("SSH", 22);
    }
    @Override
    public int evaluateRisk(String rawInput){
        if(rawInput == null || rawInput.isEmpty())
            return 0;
        String cmd = rawInput.toLowerCase();
        if (cmd.contains("wget") || cmd.contains("curl") || cmd.contains("chmod"))  //high risk point towards payload download ar command executuon thats why
            return 50;
        if(cmd.contains("/etc/passwd") || cmd.contains("/etc/shadow") || cmd.contains("uname"))  //reconing ar sensitive file read
            return 35;
        if(cmd.contains("login") || cmd.contains("root") || cmd.contains("admin"))   //tried for initial entry low risk thats why (auth attempt != active compromise for root) for now
            return 15;
        return super.evaluateRisk(rawInput);
    }
    @Override
    public void displayInfo(){
        System.out.println("[SSH] HoneyPot Port: " +getDefaultPort() + " | Auth and shell Telemetry" );
    }
}
