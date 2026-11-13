defmodule Zigris.ShmBuf do
  @moduledoc """
  Zero-copy cross-process shared-memory buffer passed over authenticated
  `AF_UNIX` `SCM_RIGHTS`.

  - **Linux**: backed by anonymous `memfd_create(MFD_ALLOW_SEALING)` with
    irreversible kernel seals (`F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE`).
    Zero filesystem entries, zero `SIGBUS` risk, and true 0-copy in both directions.
  - **macOS**: backed by immediately unlinked `shm_open` with a kernel-enforced
    `O_RDONLY` file descriptor (zero filesystem entries, 0-copy BEAM -> Worker).
  """

  alias Zigris.ShmNif

  @type t :: %__MODULE__{
          resource: reference(),
          size: non_neg_integer(),
          sealed: boolean()
        }

  @enforce_keys [:resource, :size, :sealed]
  defstruct [:resource, :size, :sealed]

  @doc """
  Returns `true` if the zero-copy shared-memory NIF is loaded or available on this host.
  """
  @spec available?() :: boolean()
  def available? do
    ShmNif.ensure_loaded() == :ok
  end

  @doc """
  Creates a read-only zero-copy shared-memory buffer from an Elixir binary.
  """
  @spec from_binary(binary()) :: {:ok, t()} | {:error, term()}
  def from_binary(binary) when is_binary(binary) do
    with :ok <- ShmNif.ensure_loaded(),
         {:ok, res, size, sealed} <- ShmNif.shm_create_ro(binary) do
      {:ok, %__MODULE__{resource: res, size: size, sealed: sealed}}
    end
  end

  @doc """
  Explicitly closes the underlying file descriptor ahead of GC.
  """
  @spec close(t()) :: :ok
  def close(%__MODULE__{resource: res}) do
    ShmNif.shm_fd_close(res)
  end
end

defmodule Zigris.DmaBuf do
  @moduledoc """
  Wrapper around a Linux `DMA-BUF` file descriptor for zero-copy hardware
  pipeline pass-through (`SCM_RIGHTS`) into isolated Zigris workers.
  """

  alias Zigris.ShmNif

  @type t :: %__MODULE__{resource: reference()}

  @enforce_keys [:resource]
  defstruct [:resource]

  @doc """
  Duplicates a raw Linux `DMA-BUF` file descriptor with `FD_CLOEXEC` for safe
  zero-copy transfer into a Zigris worker.
  """
  @spec from_fd(non_neg_integer()) :: {:ok, t()} | {:error, term()}
  def from_fd(fd) when is_integer(fd) and fd >= 0 do
    with :ok <- ShmNif.ensure_loaded(),
         {:ok, res} <- ShmNif.dmabuf_wrap_fd(fd) do
      {:ok, %__MODULE__{resource: res}}
    end
  end

  @doc """
  Explicitly closes the duplicated `DMA-BUF` descriptor ahead of GC.
  """
  @spec close(t()) :: :ok
  def close(%__MODULE__{resource: res}) do
    ShmNif.shm_fd_close(res)
  end
end
