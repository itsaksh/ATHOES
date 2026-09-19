interface Props {
  label: string;
  description: string;
  checked: boolean;
  onChange: (next: boolean) => void;
  disabled?: boolean;
}

export default function Toggle({ label, description, checked, onChange, disabled }: Props) {
  return (
    <div className="toggle-row">
      <div>
        <div>{label}</div>
        <div className="desc">{description}</div>
      </div>
      <button
        type="button"
        className={`switch${checked ? ' on' : ''}`}
        onClick={() => onChange(!checked)}
        disabled={disabled}
        aria-pressed={checked}
        aria-label={label}
      >
        <span className="knob" />
      </button>
    </div>
  );
}
