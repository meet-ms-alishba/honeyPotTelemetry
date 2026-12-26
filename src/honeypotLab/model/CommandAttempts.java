package honeypotLab.model;

public class CommandAttempts {
    private String rawInput;
    private int riskWight;
    public CommandAttempts(String input, int risk){
        this.rawInput = input;
        this.riskWight=risk;
    }
    public String getRawInput(){
        return rawInput;
    }
    public int getRiskWeight(){
        return riskWight;
    }
    public void displayInfo(){
        System.out.println("Command: " +rawInput +" Risk: " +riskWight);
    }
}
