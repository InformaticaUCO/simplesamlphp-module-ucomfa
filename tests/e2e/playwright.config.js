const { defineConfig } = require('@playwright/test');

module.exports = defineConfig({
  // All the tests share the sandbox user "employee"
  workers: 1,
  forbidOnly: !!process.env.CI,
  reporter: 'list',
  use: {
    baseURL: process.env.SANDBOX_URL || 'http://localhost:8080',
    channel: 'chrome',
    locale: 'en-US',
    trace: 'retain-on-failure',
  },
});
