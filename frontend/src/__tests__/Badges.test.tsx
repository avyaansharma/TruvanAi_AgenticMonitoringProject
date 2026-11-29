import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { SourceChip } from "../components/Badges";

describe("SourceChip", () => {
  it("renders 'AI-Suggested (Unreviewed)' and never 'Gemini Verified' for unconfirmed Gemini classifications", () => {
    render(<SourceChip source="gemini" confirmed={false} />);
    expect(screen.getByText("AI-Suggested (Unreviewed)")).toBeInTheDocument();
    expect(screen.queryByText(/Gemini Verified/i)).not.toBeInTheDocument();
  });

  it("renders 'Human Attested' when confirmed is true", () => {
    render(<SourceChip source="gemini" confirmed={true} />);
    expect(screen.getByText("Human Attested")).toBeInTheDocument();
    expect(screen.queryByText("AI-Suggested (Unreviewed)")).not.toBeInTheDocument();
  });
});
