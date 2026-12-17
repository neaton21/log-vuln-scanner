from scanner.logs.parsers.ssh_auth import ParseStats, SSHAuthLogParser

# Registry of available log formats, keyed by the name used on the command line.
PARSERS = {
    SSHAuthLogParser.name: SSHAuthLogParser,
}

__all__ = ["PARSERS", "ParseStats", "SSHAuthLogParser"]
