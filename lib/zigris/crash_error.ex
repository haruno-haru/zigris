defmodule Zigris.CrashError do
  @moduledoc """
  Exception raised by bang (`!`) worker functions when the isolated Zig worker crashes.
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

defmodule Zigris.CallError do
  @moduledoc """
  Exception raised by bang (`!`) worker functions when a call returns a non-crash error.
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
