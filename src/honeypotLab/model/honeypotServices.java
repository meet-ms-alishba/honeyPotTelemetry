package honeypotLab.model;

public abstract class honeypotServices implements RiskEvaluator {
    private String serviceName;
    private int defaultPort;

    public honeypotServices(String name, int port) {
        this.serviceName = name;
        this.defaultPort = port;
    }

    public String getServiceName() {
        return serviceName;
    }

    public int getDefaultPort() {
        return defaultPort;
    }


    public void displayInfo() {
        System.out.println("Service: " + serviceName + " |  Port: " + defaultPort);
    }
}
