import com.follow.clash.core.mobile.Mobile;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;

public final class SystemDnsSmoke {
    public static void main(String[] args) throws Exception {
        try (BufferedReader input = new BufferedReader(
                new InputStreamReader(System.in, StandardCharsets.UTF_8))) {
            String command;
            while ((command = input.readLine()) != null) {
                if (command.startsWith("dns:")) {
                    Mobile.updateDns(command.substring(4));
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
