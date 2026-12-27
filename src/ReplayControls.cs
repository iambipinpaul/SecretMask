using System.Text.Json;

namespace SecretMask;

// Only a matching number in a past call can be OMITTED. Never pass through
// the digits or change the tool invocation, its result or an approval decision.
// Reviewed against openai/codex rust-v0.180.0. Do not infer trust from tools
// declared in a request, or from a third-party tool sharing a built-in name.
internal static class ReplayControls
{
    public static bool ValidAlias(string value) =>
        value.Length is > 0 and <= 64 && value[0] != '-' && value.All(c => char.IsAsciiLetterOrDigit(c) || c is '_' or '-') &&
        !value.StartsWith("mcp__", StringComparison.OrdinalIgnoreCase) &&
        value is not ("mcp" or "functions" or "multi_agent_v1" or "clock" or "codex_tui" or "web"
            or "history" or "notes" or "memories" or "goals" or "permissions" or "codex_settings");

    public static bool CanOmit(JsonElement call, JsonElement args, JsonProperty field, string? agentNamespace)
    {
        if (!field.Value.TryGetInt32(out int value) || value < 0)
        {
            return false;
        }

        bool Has(string key, JsonValueKind kind = JsonValueKind.String) =>
            args.TryGetProperty(key, out var arg) && arg.ValueKind == kind;
        bool Targets(bool threads)
        {
            if (!args.TryGetProperty("targets", out var targets) || targets.ValueKind != JsonValueKind.Array ||
                targets.GetArrayLength() == 0 || (threads && targets.GetArrayLength() > 8))
            {
                return false;
            }

            foreach (var target in targets.EnumerateArray())
            {
                var id = target;
                if (threads && (target.ValueKind != JsonValueKind.Object || !target.TryGetProperty("threadId", out id)))
                {
                    return false;
                }

                if (id.ValueKind != JsonValueKind.String || string.IsNullOrEmpty(id.GetString()))
                {
                    return false;
                }
            }
            return true;
        }

        // Tool search uses an object on the wire. Function calls use a JSON string.
        if (call.GetProperty("type").ValueEquals("tool_search_call"))
        {
            return field.NameEquals("limit") && value > 0 && Has("query") &&
                call.TryGetProperty("execution", out var execution) && execution.ValueKind == JsonValueKind.String &&
                execution.ValueEquals("client") && !call.TryGetProperty("namespace", out _) && !call.TryGetProperty("name", out _);
        }

        if (!call.TryGetProperty("name", out var name) || name.ValueKind != JsonValueKind.String)
        {
            return false;
        }

        string tool = name.GetString()!;
        string ns = "functions";
        if (call.TryGetProperty("namespace", out var explicitNamespace))
        {
            if (explicitNamespace.ValueKind != JsonValueKind.String)
            {
                return false;
            }

            if (!explicitNamespace.ValueEquals(""))
            {
                ns = explicitNamespace.GetString()!;
            }
        }
        else if (tool.IndexOf('.') is > 0 and var dot)
        {
            // Some historical clients flatten the namespace into the function name.
            ns = tool[..dot];
            tool = tool[(dot + 1)..];
        }

        if (tool == "wait_agent" && field.NameEquals("timeout_ms") && value > 0)
        {
            if (ns == "multi_agent_v1")
            {
                return Targets(threads: false);
            }

            if (ns == "functions")
            {
                return true;
            }
            // V2 has exactly one optional field. Extra data cannot select this exception.
            return (ns == "collaboration" || ns == agentNamespace) && args.GetPropertyCount() == 1;
        }

        return (ns, tool, field.Name) switch
        {
            ("functions", "wait", "yield_time_ms") => value is > 0 and <= 300_000 && Has("cell_id"),
            ("functions", "wait", "max_tokens") => value > 0 && Has("cell_id"),
            ("functions", "wait", "timeout_ms") => value > 0 && Has("ids", JsonValueKind.Array),
            ("functions", "exec_command", "yield_time_ms" or "max_output_tokens") => Has("cmd"),
            ("functions", "exec_command", "timeout_ms") => value > 0 && Has("cmd"),
            ("functions", "write_stdin", "yield_time_ms" or "max_output_tokens") => Has("session_id", JsonValueKind.Number),
            ("functions", "shell", "timeout_ms") => value > 0 && Has("command", JsonValueKind.Array),
            ("functions", "shell_command", "timeout_ms") => value > 0 && Has("command"),

            ("codex_tui", "wait_threads", "timeoutMs") => value <= 120_000 && Targets(threads: true),
            ("codex_tui", "list_threads" or "list_archived_threads", "limit") => value is > 0 and <= 50,
            ("codex_tui", "read_thread", "turnLimit") => value is > 0 and <= 10 && Has("threadId"),
            ("codex_tui", "read_thread", "maxOutputCharsPerItem") => value <= 20_000 && Has("threadId"),

            ("history", "list_windows" or "list_items", "limit") => value > 0,
            ("history", "list_items", "max_chars_per_item") => value > 0,
            ("history", "read_item", "offset_chars" or "limit_chars") =>
                (value > 0 || field.NameEquals("offset_chars")) && Has("item_id") && Has("window_id"),
            ("history", "search_contents", "limit") => value > 0 && Has("query"),
            ("notes", "list_files_by_prefix", "max_results") => value > 0,
            ("notes", "read_file", "start_line" or "stop_line" or "offset_chars") =>
                (value > 0 || field.NameEquals("offset_chars")) && Has("path"),
            ("notes", "search_contents", "max_files" or "max_matches_per_file") => value > 0 && Has("query"),
            ("memories", "list", "max_results") => value > 0,
            ("memories", "read", "max_lines" or "line_offset") => value > 0 && Has("path"),
            ("memories", "search", "context_lines" or "max_results") =>
                (value > 0 || field.NameEquals("context_lines")) && Has("queries", JsonValueKind.Array),
            _ => false
        };
    }
}
