import { z } from 'zod';

/**
 * Zod validation schema for the AddProjectModal form.
 * Enforces rigorous data integrity, formatting rules, and required constraints
 * across all project onboarding columns.
 */
export const projectFormSchema = z.object({
  id: z
    .string()
    .trim()
    .min(3, 'Project Key / ID must be at least 3 characters (e.g. PRJ-MATC-87)')
    .max(40, 'Project ID cannot exceed 40 characters')
    .regex(
      /^[A-Z0-9_-]+$/,
      'Project ID must contain only uppercase alphanumeric characters, hyphens, and underscores'
    ),

  name: z
    .string()
    .trim()
    .min(2, 'Project Name must be at least 2 characters')
    .max(80, 'Project Name cannot exceed 80 characters'),

  gitlab_url: z
    .string()
    .trim()
    .min(1, 'GitLab Repository URL is required')
    .refine(
      (val) => {
        if (!val) return false;
        // Supports HTTPS, HTTP, and Git SSH formats (e.g. https://gitlab... or git@gitlab...)
        const isHttpGit = /^https?:\/\/[a-zA-Z0-9_.-]+(\/|\:)[^\s]+$/i.test(val);
        const isSshGit = /^(git@[a-zA-Z0-9_.-]+(\:|\/)[^\s]+|ssh:\/\/[^\s]+)$/i.test(val);
        return isHttpGit || isSshGit;
      },
      {
        message:
          'Must be a valid GitLab URL (e.g. https://gitlab.internal.corp/payments/core.git or git@gitlab.com:org/repo.git)',
      }
    ),

  default_branch: z
    .string()
    .trim()
    .min(1, 'Default Branch is required')
    .regex(
      /^[a-zA-Z0-9_./-]+$/,
      'Branch name can only contain letters, numbers, slashes, underscores, and hyphens'
    ),

  project_type: z
    .string()
    .trim()
    .min(1, 'Project Type dropdown selection is required')
    .refine(
      (val) => val !== '' && !val.startsWith('--'),
      { message: 'Please select a valid Project Type from the dropdown' }
    ),

  leadArchitect: z
    .string()
    .trim()
    .min(2, 'Lead Architect / AppSec Owner is required (minimum 2 characters)'),

  security_owner: z
    .string()
    .trim()
    .min(2, 'Security Owner is required (minimum 2 characters)'),

  description: z
    .string()
    .trim()
    .min(10, 'Project Description must be at least 10 characters for audit compliance')
    .max(1000, 'Description cannot exceed 1000 characters'),

  data_classification: z
    .string()
    .trim()
    .min(1, 'Data Classification dropdown selection is required'),

  environment: z
    .string()
    .trim()
    .min(1, 'Target Environment selection is required'),

  review_frequency: z
    .string()
    .trim()
    .min(1, 'Review Frequency dropdown selection is required'),

  approval_group: z
    .string()
    .trim()
    .min(1, 'Approval Group is required'),

  criticality_tier: z
    .string()
    .trim()
    .min(1, 'Criticality Tier selection is required'),

  tags: z
    .array(z.string())
    .min(1, 'At least one Governance & Environment Scope Tag is required'),

  complianceScore: z
    .number()
    .min(50, 'Baseline SLA target must be at least 50%')
    .max(100, 'Baseline SLA target cannot exceed 100%'),

  healthState: z.enum(['PASSED', 'DEGRADED', 'CRITICAL']),
});

export type ProjectFormValues = z.infer<typeof projectFormSchema>;
