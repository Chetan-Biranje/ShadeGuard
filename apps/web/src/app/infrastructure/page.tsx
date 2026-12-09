import { FindingsView } from "@/components/FindingsView";

export default function InfrastructureSecurityPage() {
  return (
    <FindingsView
      title="Infrastructure Security"
      subtitle="Kubernetes manifest, Terraform HCL, and cloud configuration auditing."
      fixedCategory="iac"
    />
  );
}
