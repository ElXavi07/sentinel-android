package com.borderprivacy.security;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;

final class RootShell {
    static final class Result {
        final int exitCode;
        final String stdout;
        final String stderr;

        Result(int exitCode, String stdout, String stderr) {
            this.exitCode = exitCode;
            this.stdout = stdout;
            this.stderr = stderr;
        }

        boolean ok() {
            return exitCode == 0;
        }
    }

    Result run(String command) {
        return run(command, 15000);
    }

    Result batch(String[] commands) {
        StringBuilder script = new StringBuilder();
        for (String command : commands) {
            if (command != null && !command.trim().isEmpty()) {
                if (script.length() > 0) {
                    script.append("; ");
                }
                script.append(command);
            }
        }
        return run(script.toString());
    }

    Result run(String command, long timeoutMs) {
        Process process = null;
        try {
            process = new ProcessBuilder("su", "-c", command).start();
            boolean finished = process.waitFor(timeoutMs, TimeUnit.MILLISECONDS);
            if (!finished) {
                process.destroyForcibly();
                return new Result(124, "", "Timed out: " + command);
            }
            return new Result(
                    process.exitValue(),
                    readAll(process.getInputStream()),
                    readAll(process.getErrorStream()));
        } catch (Exception e) {
            if (process != null) {
                process.destroyForcibly();
            }
            return new Result(127, "", e.getMessage() == null ? e.toString() : e.getMessage());
        }
    }

    List<Result> runAll(List<String> commands) {
        List<Result> results = new ArrayList<>();
        if (commands == null || commands.isEmpty()) {
            return results;
        }
        results.add(batch(commands.toArray(new String[0])));
        return results;
    }

    private String readAll(java.io.InputStream stream) throws Exception {
        StringBuilder builder = new StringBuilder();
        try (BufferedReader reader = new BufferedReader(new InputStreamReader(stream, StandardCharsets.UTF_8))) {
            String line;
            while ((line = reader.readLine()) != null) {
                builder.append(line).append('\n');
            }
        }
        return builder.toString().trim();
    }
}
