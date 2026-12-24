import path from "node:path";
import { createDeviceEnrollmentClient } from "../../clients/core/hellolynk-device-enrollment.mjs";
import { createNeutralHostInstallationStore } from "../../clients/core/hellolynk-neutral-host-installation-store.mjs";
import { validateWorkbenchConnectionInput } from "../../clients/core/hellolynk-workbench-connection.mjs";
import { ANTIGRAVITY_SCOPES, createHostProtectedStore } from "../../clients/core/hellolynk-host-protected-store.mjs";

// Operator-only setup, never a model tool. Reuse the approved device, never a
// different client's delegate, and derive the association from its installation.
const client = "antigravity", profileId = "instance-antigravity";
export async function authorizeRegisteredDesktop(installationStore, store) {
  const binding = await installationStore.resolveBinding({ profileId });
  if (binding.profileId !== profileId || binding.adapters.length !== 1 || binding.adapters[0] !== client)
    throw new Error("neutral_antigravity_capability_binding_mismatch");
  const { region, principalId, delegateId, hostInstallationId } = binding;
  const owner = { profileId, region, principalId, delegateId, hostInstallationId };
  try {
    await store.verifyAntigravityNeutralBinding(owner);
    return { reused: true };
  } catch (error) {
    if (error.code !== "neutral_antigravity_binding_configuration_required") throw error;
  }
  const capability = await store.issue({ ...owner, adapterId: client, version: 2, scopes: ANTIGRAVITY_SCOPES });
  capability.secretBuffer.fill(0);
  try {
    await store.verifyAntigravityNeutralBinding(owner);
    return { reused: false };
  } catch (error) {
    await store.revoke(capability.capabilityId);
    throw error;
  }
}

export async function connectDesktop(accounts, input, revision) {
  const { hellolynkId, instanceName } = validateWorkbenchConnectionInput(input);
  if (process.platform !== "win32") throw new Error("antigravity_setup_input_invalid");
  return accounts.runForAccount(revision, async hostRoot => {
    const installationStore = createNeutralHostInstallationStore({ root: hostRoot });
    const protectedStore = createHostProtectedStore({ root: hostRoot, installationStore, followClientAccount: false });
    const enrollment = createDeviceEnrollmentClient({ root: path.dirname(hostRoot), hostRoot, baseUrl: "https://hellolynk.com" },
      { installationStore, protectedStore });
    const result = await enrollment.connect({ clientType: client, profileId, hellolynkId, requestedName: instanceName || client });
    if (result.status === "confirmation_required") return { status: result.status, verificationUrl: result.verificationUrl };
    if (result.status !== "registered" || result.clientType !== client || result.profileId !== profileId)
      throw new Error("antigravity_enrollment_failed");
    await authorizeRegisteredDesktop(installationStore, protectedStore);
    return { status: "registered", instanceName: result.instanceName,
      ...(result.recoveredExistingName ? { recoveredExistingName: true } : {}) };
  });
}
