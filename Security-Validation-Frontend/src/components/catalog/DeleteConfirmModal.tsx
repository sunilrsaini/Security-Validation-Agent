import React from 'react';

interface DeleteConfirmModalProps {
  isOpen: boolean;
  onClose: () => void;
  onConfirm: () => void;
  itemTitle: string;
  itemCode: string;
  itemType: 'Checklist' | 'Security Module' | 'Project Type';
}

export const DeleteConfirmModal: React.FC<DeleteConfirmModalProps> = ({
  isOpen,
  onClose,
  onConfirm,
  itemTitle,
  itemCode,
  itemType,
}) => {
  if (!isOpen) return null;

  return (
    <div className="fixed inset-0 z-60 flex items-center justify-center p-4 bg-black/75 backdrop-blur-sm animate-in fade-in">
      <div className="w-full max-w-md bg-surface-container-low border border-error/40 rounded-2xl shadow-2xl p-6 space-y-4">
        <div className="flex items-center gap-3">
          <div className="w-12 h-12 rounded-xl bg-error-container/20 border border-error/40 flex items-center justify-center text-error shrink-0">
            <span className="material-symbols-outlined text-[28px]">warning</span>
          </div>
          <div>
            <h3 className="text-base font-headline font-bold text-on-surface">
              Delete {itemType}
            </h3>
            <p className="text-xs text-outline">
              Permanent catalog removal confirmation
            </p>
          </div>
        </div>

        <div className="p-3 rounded-xl bg-surface-container border border-surface-container-high space-y-1 text-xs">
          <div className="flex items-center gap-2">
            <span className="text-outline">Item Code:</span>
            <span className="font-mono text-primary font-bold">{itemCode}</span>
          </div>
          <div className="flex items-center gap-2">
            <span className="text-outline">Name:</span>
            <span className="font-semibold text-on-surface truncate">{itemTitle}</span>
          </div>
        </div>

        <p className="text-xs text-outline leading-relaxed">
          Are you sure you want to delete this {itemType.toLowerCase()}? This action will permanently remove it from the security catalog and cannot be undone. Active pipelines relying on this {itemType.toLowerCase()} may fail validation gates.
        </p>

        <div className="pt-2 flex items-center justify-end gap-3">
          <button
            type="button"
            onClick={onClose}
            className="px-4 py-2 rounded-xl bg-surface-container-high hover:bg-surface-bright text-xs font-semibold text-on-surface transition-colors"
          >
            Cancel
          </button>
          <button
            type="button"
            onClick={() => {
              onConfirm();
              onClose();
            }}
            className="px-4 py-2 rounded-xl bg-error text-on-error hover:bg-error-container text-xs font-bold transition-all shadow-md flex items-center gap-1.5 cursor-pointer"
          >
            <span className="material-symbols-outlined text-[16px]">delete_forever</span>
            <span>Confirm Deletion</span>
          </button>
        </div>
      </div>
    </div>
  );
};
