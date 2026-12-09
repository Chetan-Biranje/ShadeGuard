import { FindingsView } from "@/components/FindingsView";

export default function ContainerSecurityPage() {
  return (
    <FindingsView
      title="Container Security"
      subtitle="Dockerfile hardening and container image vulnerability findings."
      fixedCategory="container"
    />
  );
}
