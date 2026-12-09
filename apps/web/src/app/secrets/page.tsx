import { FindingsView } from "@/components/FindingsView";

export default function ExposedSecretsPage() {
  return (
    <FindingsView
      title="Exposed Secrets"
      subtitle="Detected credentials and private keys automatically redacted prior to storage."
      fixedCategory="secret"
    />
  );
}
