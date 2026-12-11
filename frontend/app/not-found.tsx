import Link from "next/link";
import { Button } from "@/components/ui/button";

export default function NotFound() {
  return (
    <div className="py-24 text-center">
      <p className="mb-4 text-muted">This page does not exist.</p>
      <Button asChild><Link href="/">Back to Command Center</Link></Button>
    </div>
  );
}
