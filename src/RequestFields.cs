using System.Text.Json;

namespace SecretMask;

// Only known paths select a special rule. Once a subtree becomes Data, a
// familiar field name inside it cannot turn it back into a protocol object.
internal static class RequestFields
{
    // A tool may declare an argument called "attachments" without sending any files.
    // Follow only schema edges. Defaults, examples and tool results remain ordinary data.
    internal enum Part
    {
        Data, Request, Input, Content, Summary, ClientMetadata, ItemMetadata,
        Tool, Schema, Properties, Definitions, Reasoning, TextOptions, ChatMessage, ChatContent,
        ChatToolCall, ChatFunction, ToolResultContent
    }

    static bool IsFunctionOutput(string? kind) => kind is "function_call_output" or "custom_tool_call_output";

    // The same tool result can be a JSON string or a list of text blocks.
    internal static Handling ApiToolData(Part part, string? kind, JsonElement item, string name) =>
        (part, name) switch
        {
            (Part.ChatFunction, "arguments") => Handling.Arguments,
            (Part.Input, "arguments") when kind == "function_call" => Handling.Arguments,
            (Part.Input, "output") when IsFunctionOutput(kind) => Handling.Result,
            (Part.ChatMessage, "content") when item.TryGetProperty("role", out var role) &&
                role.ValueKind == JsonValueKind.String && role.GetString() is "tool" or "function" => Handling.Result,
            (Part.ChatContent, "content") when kind == "tool_result" => Handling.Result,
            (Part.ToolResultContent, "text") => Handling.Result,
            _ => Handling.Text
        };

    internal static Part Child(Part parent, JsonElement item, JsonProperty field, bool codex, string? kind)
    {
        bool HasType(string name) => item.TryGetProperty("type", out var type) &&
            type.ValueKind == JsonValueKind.String && type.ValueEquals(name);

        if (field.Value.ValueKind == JsonValueKind.Array)
        {
            if (!codex && ApiToolData(parent, kind, item, field.Name) == Handling.Result)
                return Part.ToolResultContent;
            return (parent, field.Name) switch
            {
                (Part.Request, "input") => Part.Input,
                (Part.Request, "messages") => Part.ChatMessage,
                (Part.ChatMessage, "content") => Part.ChatContent,
                (Part.ChatMessage, "tool_calls") when !codex => Part.ChatToolCall,
                (Part.Request, "functions") when !codex => Part.Tool,
                (Part.Request, "tools") => Part.Tool,
                (Part.Input, "content") => Part.Content,
                (Part.Input, "summary") when HasType("reasoning") => Part.Summary,
                (Part.Input, "tools") when HasType("additional_tools") || HasType("tool_search_output") => Part.Tool,
                (Part.Tool, "tools") when HasType("namespace") => Part.Tool,
                (Part.Schema, "anyOf" or "allOf" or "oneOf" or "prefixItems" or "items") => Part.Schema,
                _ => Part.Data
            };
        }
        if (field.Value.ValueKind != JsonValueKind.Object) return Part.Data;
        return (parent, field.Name) switch
        {
            (Part.Request, "client_metadata") => Part.ClientMetadata,
            (Part.Input, "internal_chat_message_metadata_passthrough") when
                item.TryGetProperty("type", out var type) && type.ValueKind == JsonValueKind.String &&
                CodexProtocol.IsInputType(type.GetString()!) => Part.ItemMetadata,
            (Part.Request, "reasoning") => Part.Reasoning,
            (Part.Request, "text") => Part.TextOptions,
            (Part.ChatMessage, "function_call") or (Part.ChatToolCall, "function") when !codex => Part.ChatFunction,
            (Part.Tool, "function") when HasType("function") => Part.Tool,
            (Part.Tool, "parameters" or "input_schema") => Part.Schema,
            (Part.Schema, "properties") => Part.Properties,
            (Part.Schema, "$defs" or "definitions" or "patternProperties") => Part.Definitions,
            (Part.Schema, "items" or "additionalProperties" or "contains" or "not" or "if" or "then" or "else") => Part.Schema,
            (Part.Properties or Part.Definitions, _) => Part.Schema,
            _ => Part.Data
        };
    }

    internal static bool IsProse(Part part, JsonElement item, string name)
    {
        if (part == Part.Request) return name is "input" or "instructions";
        if (part is not (Part.Input or Part.Content or Part.ChatMessage or Part.ChatContent)) return false;
        if (item.TryGetProperty("role", out var role) && (role.ValueKind != JsonValueKind.String ||
            role.GetString() is not ("user" or "assistant" or "system" or "developer"))) return false;
        if (!item.TryGetProperty("type", out var type))
            return (part is Part.Input or Part.ChatMessage) && name == "content" && role.ValueKind == JsonValueKind.String;
        if (type.ValueKind != JsonValueKind.String) return false;
        return part switch
        {
            Part.Input => name == "content" && type.GetString() is "message" or "agent_message",
            Part.Content or Part.ChatContent => name == "text" && type.GetString() is "input_text" or "output_text" or "text",
            _ => false
        };
    }

    static bool IsDeclaration(Part part, JsonProperty field) =>
        part == Part.Properties && field.Value.ValueKind is JsonValueKind.Object or JsonValueKind.True or JsonValueKind.False;

    internal static void CheckField(TextFilter filter, bool codex, Part part, string? kind, JsonProperty field)
    {
        if (!IsDeclaration(part, field) && field.Name is "image_url" or "file_data" or "input_audio" or "attachments")
            throw new UnsafePayload(Rejection.MediaField);
        if (field.NameEquals("type") && field.Value.ValueKind == JsonValueKind.String)
        {
            if (codex && field.Value.ValueEquals("image_generation_call")) throw new UnsafePayload(Rejection.UnsupportedItem);
            if (field.Value.ValueEquals("mcp")) throw new UnsafePayload(Rejection.RemoteTool);
            if (field.Value.GetString() is "input_image" or "image" or "image_url" or "input_audio" or "audio"
                or "input_file" or "file" or "document" or "computer_screenshot")
                throw new UnsafePayload(Rejection.UnsupportedItem);
        }
        if (!(codex && ProtocolName(part, kind, field.Name)) && filter.Contains(field.Name)
            && !(codex && part == Part.ClientMetadata && field.Value.ValueKind == JsonValueKind.String))
            throw new UnsafePayload(Rejection.PropertyName);
    }

    // Protect the entire value, including nested objects such as a shell action.
    internal static bool MustStayIntact(bool codex, Part part, string? kind, JsonProperty field)
    {
        if (!IsDeclaration(part, field) && field.Name is "model" or "type" or "signature" or "encrypted_content" or "thinking")
            return true;
        if (!codex) return part switch
        {
            Part.Request => field.Name is "tool_choice" or "function_call",
            Part.Tool or Part.ChatFunction => field.Name == "name",
            Part.ChatToolCall => field.Name == "id",
            Part.ChatMessage => field.Name is "role" or "name" or "tool_call_id",
            Part.ChatContent => field.Name is "id" or "name" or "tool_use_id" ||
                kind == "redacted_thinking" && field.Name == "data",
            // Ordinary API item IDs still use strict masking. Only tool
            // references have to agree with a separate result in history.
            Part.Input => field.Name is "role" or "call_id" or "name" or "namespace" or "encrypted_function_args",
            _ => false
        };
        return part switch
        {
            Part.Reasoning => field.Name is "context" or "effort" or "summary",
            Part.TextOptions => field.Name == "verbosity",
            Part.Request => field.Name is "service_tier" or "tool_choice",
            Part.Input => field.Name is "encrypted_function_args" or "status" or "phase" or "execution"
                || kind == "local_shell_call" && field.Name == "action",
            _ => false
        };
    }

    // Only fixed Responses vocabulary at its protocol location is structural.
    // Never give arbitrary user objects, schema property names or tool results this exemption.
    static bool ProtocolName(Part part, string? kind, string name) => part switch
    {
        Part.Request => name is "model" or "instructions" or "input" or "tools" or "tool_choice"
            or "parallel_tool_calls" or "stream" or "store" or "reasoning" or "text" or "include"
            or "client_metadata" or "prompt_cache_key" or "service_tier",
        Part.Input when name == "input" => kind == "custom_tool_call",
        Part.Input when name is "author" or "recipient" => kind == "agent_message",
        Part.Input when name == "phase" => kind == "message",
        Part.Input when name == "execution" => kind is "tool_search_call" or "tool_search_output",
        Part.Input when name == "namespace" => kind is "function_call" or "custom_tool_call"
            or "function_call_output" or "custom_tool_call_output",
        Part.Input => name is "id" or "type" or "role" or "content" or "output" or "call_id"
            or "name" or "arguments" or "tools" or "status" or "summary" or "encrypted_content",
        Part.Content => name is "type" or "text" or "encrypted_content",
        Part.Summary => name is "type" or "text",
        Part.Reasoning => name is "effort" or "summary" or "context",
        Part.TextOptions => name is "verbosity" or "format",
        Part.Tool => name is "name" or "description" or "type" or "parameters" or "strict" or "tools",
        Part.Schema => name is "type" or "description" or "items" or "properties" or "required"
            or "additionalProperties" or "enum" or "anyOf" or "oneOf" or "allOf",
        _ => false
    };

    // Keep structural vocabulary distinct from variables. A name or a familiar
    // value inside an arbitrary tool result must never select a protocol rule.
    internal enum Handling { Text, Optional, Id, State, Literal, Setting, Protected, Arguments, Result }

    internal static Handling StringHandling(Part part, string? kind, JsonElement item, string name, string value)
    {
        if (part == Part.Input)
        {
            if (name == "id" && CodexProtocol.IsOptionalMessageId(kind, item, value)) return Handling.Optional;
            if (name is "id" or "call_id") return Handling.Id;
            if (name == "encrypted_content" && CodexProtocol.IsReplayItem(kind)) return Handling.State;
            if (name == "arguments" && kind is "function_call" or "tool_search_call") return Handling.Arguments;
            if (name == "output" && IsFunctionOutput(kind)) return Handling.Result;
        }

        return (part, name) switch
        {
            (Part.Request, "prompt_cache_key") or (Part.ClientMetadata, _) => Handling.Optional,
            (Part.Request, "model") => Option(CodexProtocol.IsKnownModel(value)),
            (Part.Request, "service_tier") => Option(value is "auto" or "default" or "flex" or "priority" or "fast" or "scale"),
            (Part.Request, "tool_choice") => Option(value is "auto" or "none" or "required"),
            (Part.Reasoning, "context") => Option(value == "all_turns"),
            (Part.Reasoning, "summary") => Option(value is "auto" or "concise" or "detailed"),
            (Part.Reasoning, "effort") => Option(value is "none" or "minimal" or "low" or "medium" or "high"
                or "xhigh" or "max" or "ultra" or "persistent"),
            (Part.TextOptions, "verbosity") => Option(value is "low" or "medium" or "high"),
            (Part.Input, "status") when CodexProtocol.IsInputType(kind ?? "") =>
                Option(value is "completed" or "in_progress" or "incomplete" or "failed"),
            (Part.Input, "execution") when kind is "tool_search_call" or "tool_search_output" =>
                Option(value is "client" or "server"),
            (Part.Input, "phase") when kind == "message" => Option(value is "commentary" or "partial_answer" or "final_answer"),
            (Part.Input, "role") => Fixed(value is "user" or "assistant" or "developer" or "system"),
            (Part.Input, "type") => Fixed(CodexProtocol.IsInputType(value)),
            (Part.Content, "type") => Fixed(value is "input_text" or "output_text" or "reasoning_text" or "text" or "encrypted_content"),
            (Part.Summary, "type") => Fixed(value == "summary_text"),
            (Part.Tool, "type") => Fixed(value is "function" or "namespace"),
            (Part.Schema, "type") => Fixed(value is "string" or "number" or "integer" or "array" or "object" or "boolean" or "null"),
            (Part.Tool or Part.Input, "name" or "namespace") => Handling.Protected,
            _ => Handling.Text
        };

        static Handling Option(bool known) => known ? Handling.Setting : Handling.Protected;
        static Handling Fixed(bool known) => known ? Handling.Literal : Handling.Protected;
    }
}
