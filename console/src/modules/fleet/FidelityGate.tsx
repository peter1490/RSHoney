/**
 * The fidelity gate lives in the investigation layer, so that the approval page (admin) shows
 * the same gate before an exposure is granted (W4).
 */
export { FidelityGate, useGatePassed } from '@/investigation';
