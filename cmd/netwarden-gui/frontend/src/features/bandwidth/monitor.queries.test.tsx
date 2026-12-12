import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { renderHook, waitFor } from "@testing-library/react"
import type { ReactNode } from "react"
import { beforeEach, describe, expect, it, vi } from "vitest"
import { useBandwidthHistory, useBandwidthMeasurements } from "./monitor.queries"

describe("bandwidth monitor queries", () => {
  const backend = {
    BandwidthMeasurements: vi.fn(),
    BandwidthHistory: vi.fn(),
  }

  beforeEach(() => {
    vi.clearAllMocks()
    window.go = { main: { GUIApp: backend } }
  })

  function wrapper() {
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    return function Wrapper({ children }: { children: ReactNode }) {
      return <QueryClientProvider client={client}>{children}</QueryClientProvider>
    }
  }

  it("fetches persisted total usage even when live monitoring is stopped", async () => {
    backend.BandwidthMeasurements.mockResolvedValue([
      {
        mac: "02:00:00:00:00:20",
        uploadBytes: 1200,
        downloadBytes: 3400,
        uploadBPS: 0,
        downloadBPS: 0,
        peakUploadBPS: 8000,
        peakDownloadBPS: 16000,
        history: [],
      },
    ])

    const { result } = renderHook(() => useBandwidthMeasurements(false), { wrapper: wrapper() })

    await waitFor(() => expect(result.current.data).toHaveLength(1))
    expect(backend.BandwidthMeasurements).toHaveBeenCalledOnce()
    expect(result.current.data?.[0].downloadBytes).toBe(3400)
  })

  it("fetches persisted usage history when a device MAC is selected", async () => {
    backend.BandwidthHistory.mockResolvedValue([
      {
        start: "2026-07-31T10:00:00Z",
        uploadBytes: 500,
        downloadBytes: 900,
        peakUploadBPS: 4000,
        peakDownloadBPS: 7200,
      },
    ])

    const { result } = renderHook(() => useBandwidthHistory("02:00:00:00:00:20", "hour"), { wrapper: wrapper() })

    await waitFor(() => expect(result.current.data).toHaveLength(1))
    expect(backend.BandwidthHistory).toHaveBeenCalledWith("02:00:00:00:00:20", "hour")
  })
})
