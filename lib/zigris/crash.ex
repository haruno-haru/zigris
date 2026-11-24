defmodule Zigris.Crash do
  @moduledoc """
  Structured forensic report captured when an isolated Zig worker panics or terminates abnormally.
  """

  @type reason :: :panic | :signal | :killed | :eof | :timeout_killed

  @type t :: %__MODULE__{
          reason: reason(),
          signal: String.t() | nil,
          exit_status: integer() | nil,
          fault_addr: String.t() | nil,
          message: String.t(),
          location: String.t() | nil,
          stacktrace: [String.t()],
          req_id: non_neg_integer() | nil,
          function: String.t() | nil,
          timeout_ms: pos_integer() | :infinity | nil,
          stderr_tail: String.t()
        }

  defstruct reason: :eof,
            signal: nil,
            exit_status: nil,
            fault_addr: nil,
            message: "",
            location: nil,
            stacktrace: [],
            req_id: nil,
            function: nil,
            timeout_ms: nil,
            stderr_tail: ""

  @doc """
  Formats a crash report into a readable multi-line diagnostic string.
  """
  @spec format(t()) :: String.t()
  def format(%__MODULE__{} = c) do
    header =
      case c.reason do
        :panic -> "Zig worker panic"
        :signal -> "Zig worker terminated by signal #{c.signal || "UNKNOWN"}"
        :killed -> "Zig worker killed (exit status #{inspect(c.exit_status)})"
        :timeout_killed -> "Zig worker killed after call timeout"
        :eof -> "Zig worker exited unexpectedly (exit status #{inspect(c.exit_status)})"
      end

    lines =
      [
        header,
        if(c.function, do: "  function: #{c.function} (req_id=#{inspect(c.req_id)})"),
        if(c.message != "", do: "  message: #{c.message}"),
        if(c.location, do: "  location: #{c.location}"),
        if(c.fault_addr, do: "  fault_addr: #{c.fault_addr}"),
        if(c.stacktrace != [],
          do: "  stacktrace:\n" <> Enum.map_join(c.stacktrace, "\n", &("    " <> &1))
        ),
        if(c.stderr_tail != "",
          do: "  stderr_tail:\n    " <> String.replace(c.stderr_tail, "\n", "\n    ")
        )
      ]
      |> Enum.reject(&is_nil/1)

    Enum.join(lines, "\n")
  end
end
