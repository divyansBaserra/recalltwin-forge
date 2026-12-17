import React from 'react';

export const PackageEcosystemIcon: React.FC<{ ecosystem?: string; size?: number }> = ({
  ecosystem,
  size = 18,
}) => {
  const eco = (ecosystem ?? '').toLowerCase();
  if (eco === 'npm' || !eco || eco === 'unknown') {
    return (
      <svg width={size} height={size} viewBox="0 0 20 20" fill="none" aria-hidden="true" style={{ flexShrink: 0 }}>
        <rect x="2" y="2" width="16" height="16" rx="2.5" fill="#CB3837" />
        <path d="M5.5 14V6H14.5V14H12V8.2H10V14H5.5Z" fill="#FFFFFF" />
      </svg>
    );
  }
  return (
    <svg width={size} height={size} viewBox="0 0 20 20" fill="none" aria-hidden="true" style={{ flexShrink: 0 }}>
      <rect x="2" y="2" width="16" height="16" rx="3" fill="#E9F2FF" stroke="#0C66E4" strokeWidth="1.2" />
      <path d="M6.5 7.5L10 5.5L13.5 7.5V12.5L10 14.5L6.5 12.5V7.5Z" stroke="#0C66E4" strokeWidth="1.4" strokeLinejoin="round" />
      <path d="M6.5 7.5L10 9.5L13.5 7.5M10 9.5V14.5" stroke="#0C66E4" strokeWidth="1.4" strokeLinejoin="round" />
    </svg>
  );
};

const AVATAR_PALETTE = ['#0C66E4', '#216E4E', '#6E5DC6', '#AE2A19', '#0055CC', '#5E4DB2'];

function avatarColor(name: string): string {
  let hash = 0;
  for (let i = 0; i < name.length; i += 1) {
    hash = (hash * 31 + name.charCodeAt(i)) >>> 0;
  }
  return AVATAR_PALETTE[hash % AVATAR_PALETTE.length];
}

export const ActorAvatarBadge: React.FC<{
  displayName: string;
  initials: string;
  isSystem?: boolean;
  muted?: boolean;
}> = ({ displayName, initials, isSystem = false, muted = false }) => {
  if (isSystem) {
    return (
      <span className="rt-actor-inline">
        <span className="rt-avatar rt-avatar-system" aria-hidden="true">
          <svg width="13" height="13" viewBox="0 0 16 16" fill="none">
            <rect x="3" y="4.5" width="10" height="8" rx="2" stroke="currentColor" strokeWidth="1.4" />
            <circle cx="6.2" cy="8.5" r="0.9" fill="currentColor" />
            <circle cx="9.8" cy="8.5" r="0.9" fill="currentColor" />
            <path d="M8 2V4.5" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" />
          </svg>
        </span>
        <span className="rt-actor-name">{displayName}</span>
      </span>
    );
  }

  return (
    <span className="rt-actor-inline">
      <span
        className="rt-avatar"
        style={{ backgroundColor: avatarColor(displayName) }}
        aria-hidden="true"
      >
        {initials}
      </span>
      <span className={`rt-actor-name ${muted ? 'rt-actor-muted' : ''}`}>{displayName}</span>
    </span>
  );
};

export const RefreshIcon: React.FC<{ size?: number }> = ({ size = 16 }) => (
  <svg width={size} height={size} viewBox="0 0 16 16" fill="none" aria-hidden="true">
    <path
      d="M13.2 6.2A5.5 5.5 0 0 0 3.7 4.7M2.8 9.8A5.5 5.5 0 0 0 12.3 11.3"
      stroke="currentColor"
      strokeWidth="1.5"
      strokeLinecap="round"
    />
    <path d="M13.5 3.3V6.5H10.3" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" />
    <path d="M2.5 12.7V9.5H5.7" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" />
  </svg>
);

export const SearchIcon: React.FC<{ size?: number }> = ({ size = 15 }) => (
  <svg width={size} height={size} viewBox="0 0 16 16" fill="none" aria-hidden="true">
    <circle cx="7" cy="7" r="4.8" stroke="currentColor" strokeWidth="1.5" />
    <path d="M10.8 10.8L14 14" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" />
  </svg>
);

export const AlertCircleIcon: React.FC<{ size?: number }> = ({ size = 16 }) => (
  <svg width={size} height={size} viewBox="0 0 16 16" fill="none" aria-hidden="true" style={{ flexShrink: 0 }}>
    <circle cx="8" cy="8" r="6.25" fill="#E2483D" />
    <path d="M8 4.7V8.4" stroke="#FFFFFF" strokeWidth="1.6" strokeLinecap="round" />
    <circle cx="8" cy="10.9" r="0.85" fill="#FFFFFF" />
  </svg>
);

export const ShieldCheckIcon: React.FC<{ size?: number }> = ({ size = 20 }) => (
  <svg width={size} height={size} viewBox="0 0 20 20" fill="none" aria-hidden="true" style={{ flexShrink: 0 }}>
    <path
      d="M10 2.2L16.5 4.8V9.4C16.5 13.4 13.7 16.7 10 17.8C6.3 16.7 3.5 13.4 3.5 9.4V4.8L10 2.2Z"
      fill="#DCFFF1"
      stroke="#22A06B"
      strokeWidth="1.5"
      strokeLinejoin="round"
    />
    <path d="M7.2 10.1L9.1 12L13 8" stroke="#22A06B" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" />
  </svg>
);

export const JsonDocIcon: React.FC<{ size?: number }> = ({ size = 20 }) => (
  <svg width={size} height={size} viewBox="0 0 20 20" fill="none" aria-hidden="true" style={{ flexShrink: 0 }}>
    <path
      d="M5 2.5H12L15.5 6V16.5C15.5 17.1 15.1 17.5 14.5 17.5H5C4.4 17.5 4 17.1 4 16.5V3.5C4 2.9 4.4 2.5 5 2.5Z"
      stroke="#626F86"
      strokeWidth="1.5"
      strokeLinejoin="round"
    />
    <path d="M12 2.5V6H15.5" stroke="#626F86" strokeWidth="1.5" strokeLinejoin="round" />
    <path d="M7 10.2H13M7 13.2H11" stroke="#626F86" strokeWidth="1.4" strokeLinecap="round" />
  </svg>
);
