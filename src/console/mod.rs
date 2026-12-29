//! Console commands. `accounts:grant-role` is how the first administrator comes to exist:
//! nobody can grant a role over HTTP until somebody holds one.

mod grant_role;
mod prune;
mod purge_deleted;
mod sms_test;

use laravel::schedule::{self, Schedule};

#[schedule::tasks]
fn schedule(schedule: &mut Schedule) {
    schedule.command("accounts:prune").daily_at("03:30");
}
