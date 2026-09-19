interface Props {
  label: string;
  value: number | string;
  danger?: boolean;
}

export default function StatCard({ label, value, danger }: Props) {
  return (
    <div className="card stat-card">
      <div className="label">{label}</div>
      <div className={`value${danger ? ' danger' : ''}`}>{value}</div>
    </div>
  );
}
