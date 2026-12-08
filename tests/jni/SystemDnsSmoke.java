import com.follow.clash.core.mobile.Mobile;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;

public final class SystemDnsSmoke {
    public static void main(String[] args) throws Exception {
        LinkedBlockingQueue<String> routes = new LinkedBlockingQueue<>();
        LinkedBlockingQueue<String> logs = new LinkedBlockingQueue<>();
        Mobile.setEventListener(data -> {
            String event = new String(data, StandardCharsets.UTF_8);
            if (event.contains("\"type\":\"routeChanged\"")) routes.offer(event);
            if (event.contains("\"type\":\"log\"")) logs.offer(event);
        });
        try (BufferedReader input = new BufferedReader(
                new InputStreamReader(System.in, StandardCharsets.UTF_8))) {
            String command;
            while ((command = input.readLine()) != null) {
                if (command.startsWith("dns:")) {
                    routes.clear();
                    Mobile.updateDns(command.substring(4));
                    continue;
                }
                if (command.equals("reset")) {
                    routes.clear();
                    Mobile.resetNetwork();
                    continue;
                }
                if (command.equals("route")) {
                    String event = routes.poll(3, TimeUnit.SECONDS);
                    if (event == null) throw new AssertionError("routeChanged was not delivered");
                    System.out.println(event);
                    continue;
                }
                if (command.equals("logs")) {
                    ArrayList<String> events = new ArrayList<>();
                    logs.drainTo(events);
                    System.out.println("{\"result\":[" + String.join(",", events) + "]}");
                    continue;
                }
                CompletableFuture<String> response = new CompletableFuture<>();
                Mobile.invokeMethod(command, data -> response.complete(
                        new String(data, StandardCharsets.UTF_8)));
                System.out.println(response.get(10, TimeUnit.SECONDS));
            }
        }
    }
}
