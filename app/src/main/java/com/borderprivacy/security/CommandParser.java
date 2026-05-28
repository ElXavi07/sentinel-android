package com.borderprivacy.security;

import java.util.Locale;

final class CommandParser {
    enum Command {
        MAXIMUM_LOCK,
        MEDIUM_LOCK,
        COORDINATES,
        TAKE_PICTURE,
        UNKNOWN
    }

    static final class ParsedCommand {
        final Command command;
        final String credentialCandidate;
        final String cameraFacing;

        ParsedCommand(Command command, String credentialCandidate, String cameraFacing) {
            this.command = command;
            this.credentialCandidate = credentialCandidate;
            this.cameraFacing = cameraFacing;
        }
    }

    ParsedCommand parse(String body) {
        String raw = body == null ? "" : body.trim();
        String normalized = raw.toLowerCase(Locale.US).replaceAll("\\s+", " ");
        Match match = firstMatch(normalized);
        if (match == null) {
            return new ParsedCommand(Command.MAXIMUM_LOCK, raw, "");
        }
        String credential = raw.substring(0, Math.min(match.index, raw.length())).trim();
        String cameraFacing = "";
        if (match.command == Command.TAKE_PICTURE) {
            if (normalized.contains("take picture front")) cameraFacing = "front";
            if (normalized.contains("take picture back")) cameraFacing = "back";
        }
        return new ParsedCommand(match.command, credential, cameraFacing);
    }

    private Match firstMatch(String normalized) {
        Match best = null;
        best = chooseEarlier(best, normalized, "maximum lock", Command.MAXIMUM_LOCK);
        best = chooseEarlier(best, normalized, "medium lock", Command.MEDIUM_LOCK);
        best = chooseEarlier(best, normalized, "coordinates please", Command.COORDINATES);
        best = chooseEarlier(best, normalized, "take picture front", Command.TAKE_PICTURE);
        best = chooseEarlier(best, normalized, "take picture back", Command.TAKE_PICTURE);
        best = chooseEarlier(best, normalized, "take picture", Command.TAKE_PICTURE);
        return best;
    }

    private Match chooseEarlier(Match best, String normalized, String phrase, Command command) {
        int index = normalized.indexOf(phrase);
        if (index < 0) return best;
        if (best == null || index < best.index) return new Match(command, index);
        return best;
    }

    private static final class Match {
        final Command command;
        final int index;

        Match(Command command, int index) {
            this.command = command;
            this.index = index;
        }
    }
}
