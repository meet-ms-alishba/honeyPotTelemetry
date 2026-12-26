package honeypotLab.model;

public class honeypotServices {
    private String serviceName;
    private int defaultPort;
    public honeypotServices(String name, int port){
        this.serviceName = name;
        this.defaultPort = port;
    }
    public String getServiceName(){
        return serviceName;
    }
    public int getDefaultPort(){
        return defaultPort;
    }
    public int evaluateRisk(String rawInput){
        if(rawInput ==null || rawInput.isEmpty()){
            return 0;
        }
        return 10;
    }
    public void displayInfo(){
        System.out.println("Service: " +serviceName + " |  Port: " +defaultPort );
    }
}
