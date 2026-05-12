/**
 * Tear down the mock platform child process.
 */
module.exports = async () => {
  const pid = Number(process.env.__MOCK_PLATFORM_PID);
  if (!pid) return;
  try {
    process.kill(pid, "SIGTERM");
  } catch {
    /* already gone */
  }
};
