import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";

import { DataTable, type DataTableColumn } from "@/design-system/components";

interface SampleRow {
  id: string;
  name: string;
}

const COLUMNS: DataTableColumn<SampleRow>[] = [
  { key: "id", header: "ID", render: (r) => r.id },
  { key: "name", header: "Name", render: (r) => r.name },
];

describe("DataTable", () => {
  it("renders loading state", () => {
    render(
      <DataTable
        columns={COLUMNS}
        rows={[]}
        rowKey={(r) => r.id}
        isLoading
      />,
    );
    expect(screen.getByRole("status")).toHaveTextContent("Loading table records");
  });

  it("renders error state with retry action", async () => {
    const user = userEvent.setup();
    const onRetry = vi.fn();
    render(
      <DataTable
        columns={COLUMNS}
        rows={[]}
        rowKey={(r) => r.id}
        error="Database timeout"
        onRetry={onRetry}
      />,
    );
    expect(screen.getByRole("alert")).toHaveTextContent("Database timeout");
    await user.click(screen.getByRole("button", { name: /retry/i }));
    expect(onRetry).toHaveBeenCalledTimes(1);
  });

  it("renders empty state when rows are empty", () => {
    render(
      <DataTable
        columns={COLUMNS}
        rows={[]}
        rowKey={(r) => r.id}
        emptyTitle="Nothing here"
        emptyDescription="No items found."
      />,
    );
    expect(screen.getByText("Nothing here")).toBeInTheDocument();
  });

  it("renders rows cleanly", () => {
    render(
      <DataTable
        columns={COLUMNS}
        rows={[{ id: "1", name: "Core Foundation" }]}
        rowKey={(r) => r.id}
      />,
    );
    expect(screen.getByText("Core Foundation")).toBeInTheDocument();
  });
});
