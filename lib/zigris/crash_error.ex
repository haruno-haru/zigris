defmodule Zigris.CrashError do
  @moduledoc """
  Exception raised when an isolated Zig worker panics or terminates abnormally
  (e.g. `SIGSEGV`, Zig panic, `SIGKILL`, or unexpected EOF).
  """

  defexception [:crash, :message]

  @impl true
  def exception(%Zigris.Crash{} = crash) do
    %__MODULE__{
      crash: crash,
      message: Zigris.Crash.format(crash)
    }
  end
end

defmodule Zigris.TimeoutError do
  @moduledoc """
  Exception raised when a Zig worker call exceeds its timeout (default 5,000 ms).

  When triggered by the worker session timer, the hung OS worker process is
  terminated and transparently respawned (`worker_restarted?: true`).
  """

  defexception [:function, :timeout_ms, :worker_restarted?, :crash, :message]

  @impl true
  def exception(opts) when is_list(opts) do
    function = Keyword.get(opts, :function)
    timeout_ms = Keyword.get(opts, :timeout_ms)
    restarted? = Keyword.get(opts, :worker_restarted?, false)
    crash = Keyword.get(opts, :crash)

    fn_part = if function, do: " #{function}", else: ""
    ms_part = if is_integer(timeout_ms), do: " after #{timeout_ms}ms", else: ""
    restart_part = if restarted?, do: " (worker restarted)", else: ""

    %__MODULE__{
      function: function,
      timeout_ms: timeout_ms,
      worker_restarted?: restarted?,
      crash: crash,
      message: "Zigris call#{fn_part} timed out#{ms_part}#{restart_part}"
    }
  end
end

defmodule Zigris.Error do
  @moduledoc """
  Exception raised by bang (`!`) variants of fallible Zig (`!T` / `!void`) functions
  when the Zig function returns an error union value.
  """

  defexception [:reason, :function, :message]

  @impl true
  def exception(opts) when is_list(opts) do
    reason = Keyword.fetch!(opts, :reason)
    function = Keyword.get(opts, :function)

    msg =
      if function do
        "Zigris function #{function} returned error: #{inspect(reason)}"
      else
        "Zigris function returned error: #{inspect(reason)}"
      end

    %__MODULE__{reason: reason, function: function, message: msg}
  end
end

defmodule Zigris.CallError do
  @moduledoc """
  Exception raised when a Zigris worker call fails due to a non-crash runtime,
  transport, argument, handle, deadlock, or circuit-breaker error.
  """

  defexception [:reason, :function, :message]

  @impl true
  def exception(opts) when is_list(opts) do
    reason = Keyword.fetch!(opts, :reason)
    function = Keyword.get(opts, :function)

    msg =
      if function do
        "Zigris call #{function} failed: #{inspect(reason)}"
      else
        "Zigris call failed: #{inspect(reason)}"
      end

    %__MODULE__{reason: reason, function: function, message: msg}
  end
end
