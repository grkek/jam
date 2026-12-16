//! One module per family of scenarios; `run` dispatches on the assignment.

mod clock;
mod faults;
mod flood;
mod heap;
mod lifecycle;
mod pair;
mod recovery;
mod remote_procedure_call;
mod supervision;
mod validate;

use foundation::stress::Scenario;

use crate::bootstrap::Assignment;

pub fn run(assignment: &Assignment, record: &mut [u8]) {
    match assignment.scenario {
        Scenario::PingPong => pair::ping_pong(assignment, record),
        Scenario::CollectorSender => flood::collector_sender(assignment),
        Scenario::Collector => flood::collector(assignment, record),
        Scenario::DeadLetter => flood::dead_letter(assignment),
        Scenario::FillVictim => flood::fill_victim(assignment),
        Scenario::Server => remote_procedure_call::server(assignment, record),
        Scenario::Client => remote_procedure_call::client(assignment, record),
        Scenario::ClientCrash => remote_procedure_call::client_crash(assignment),
        Scenario::SelfCycle => validate::self_cycle(assignment),
        Scenario::SizeProbe => validate::size_probe(),
        Scenario::SystemCallFuzz => validate::system_call_fuzz(assignment),
        Scenario::QuickExit => {}
        Scenario::SpinHog => lifecycle::spin_hog(assignment),
        Scenario::BlockForever => lifecycle::block_forever(record),
        Scenario::RaceReceiver => lifecycle::race_receiver(record),
        Scenario::RaceSender => lifecycle::race_sender(assignment, record),
        Scenario::LoadSender => flood::load_sender(assignment, record),
        Scenario::RecoveryProbe => recovery::probe(assignment, record),
        Scenario::ReincarnationProbe => recovery::reincarnation_probe(assignment, record),
        Scenario::ReincarnationTrafficSender => {
            recovery::reincarnation_traffic_sender(assignment, record)
        }
        Scenario::CrashBreakpoint => faults::breakpoint(),
        Scenario::CrashNullWrite => faults::null_write(),
        Scenario::CrashExecuteData => faults::execute_data(),
        Scenario::CrashUndefined => faults::undefined_instruction(),
        Scenario::CrashPanic => faults::panic(),
        Scenario::CrashStackOverflow => faults::stack_overflow(),
        Scenario::CrashWriteCode => faults::write_code(),
        Scenario::TimeAndYield => clock::time_and_yield(),
        Scenario::HeapGrowth => heap::heap_growth(),
        Scenario::HeapBudget => heap::heap_budget(),
        Scenario::SpinForever => supervision::spin_forever(),
        Scenario::LifecycleWatch => supervision::lifecycle_watch(record),
        Scenario::LifecycleTether => supervision::lifecycle_tether(record),
        Scenario::LifecycleSubject => supervision::lifecycle_subject(assignment, record),
        Scenario::TerminateIntruder => supervision::terminate_intruder(assignment),
        Scenario::StewardDemo => supervision::steward_demo(record),
    }
}
