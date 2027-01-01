import { MigrationDetail } from "@/components/MigrationDetail";

export const dynamic = "force-dynamic";

export default async function MigrationDetailPage({
  params,
}: {
  params: Promise<{ id: string }>;
}) {
  const { id } = await params;
  return <MigrationDetail migrationId={id} />;
}
