defmodule Zigris.Handle do
  @moduledoc """
  Opaque generational reference to a stateful object living inside a Zigris worker.

  Handles carry both the worker's internal slot generation (`generation`) and the
  Elixir session's OS-process respawn generation (`session_gen`), ensuring stale
  handles are rejected cleanly after a worker crash or explicit release.
  """

  @type t :: %__MODULE__{
          id: non_neg_integer(),
          generation: non_neg_integer(),
          type: String.t(),
          worker: pid(),
          session_gen: non_neg_integer()
        }

  @enforce_keys [:id, :generation, :type, :worker, :session_gen]
  defstruct [:id, :generation, :type, :worker, :session_gen]

  @doc """
  Explicitly releases a handle inside its owning worker, invoking its Zig `deinit`.
  """
  @spec drop(t()) :: :ok | {:error, term()}
  def drop(%__MODULE__{worker: worker} = handle) do
    Zigris.Session.drop_handle(worker, handle)
  end
end
