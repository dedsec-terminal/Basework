# Windows Scheduled Tasks

## Fundamentals

Task Scheduler is a native Windows component that enables the automated execution of tasks at predefined times or in response to specific events. The architecture relies on the Task Scheduler service (`schedule` service) which manages the execution environment and task registration.

Tasks are composed of:
- **Triggers**: Conditions that start the task (time-based, event-based, boot-time, logon, idle state, WNF state change).
- **Actions**: The actual payload or operation to perform (executing a program, COM handler, sending an email, displaying a message).
- **Principals**: The security context under which the task executes (e.g., SYSTEM, LocalService, NetworkService, or specific user).
- **Settings/Conditions**: Constraints limiting when the task runs (e.g., only on AC power, network availability).

Task Scheduler natively stores task configurations in XML format within the filesystem at `%SystemRoot%\System32\Tasks\` and creates corresponding registry keys under `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache`.

The `schtasks.exe` command-line utility facilitates task creation, deletion, querying, and modification. 
Example syntax for querying a task:
`schtasks /query /tn "TaskName" /xml`

### Task XML Structure
Task configuration files are standard XML documents adhering to the Task Scheduler schema. Key elements include:
- `<RegistrationInfo>`: Metadata regarding task creation, author, and description.
- `<Triggers>`: Child elements define specific trigger types (e.g., `<TimeTrigger>`, `<LogonTrigger>`, `<EventTrigger>`, `<WnfStateChangeTrigger>`).
- `<Principals>`: Defines the `<UserId>` and `<RunLevel>` (e.g., `HighestAvailable`).
- `<Actions>`: Contains elements like `<Exec>` defining the `<Command>` and `<Arguments>`, or `<ComHandler>` referencing a CLSID for execution.

### Registry TaskCache Structure
Task execution state and indexing are maintained in the Registry:
- `TaskCache\Tree`: Contains the folder structure and task names.
- `TaskCache\Tasks`: Contains the task metadata indexed by a unique GUID.
- `TaskCache\Logon`, `TaskCache\Boot`, `TaskCache\Maintenance`: Subkeys indexing tasks by specific trigger types.

When a task is created, the service creates the XML file and populates the TaskCache keys. Removing the XML file does not remove the task if the registry keys remain intact. Conversely, attackers may manipulate the Security Descriptor (SDDL) in the Registry to hide the task from standard management tools (e.g., modifying the `Index` value in `TaskCache\Tree`).

### COM Handlers and Advanced Execution
Tasks can be configured to execute via COM handlers rather than direct executables. When a `<ComHandler>` action is defined, Task Scheduler instantiates the specified CLSID in process (via `taskeng.exe` or `svchost.exe`) or out of process. This mechanism is frequently used for stealth, as command-line logging mechanisms will not capture a standard process creation event for the payload.

### Persistence Mechanism
Scheduled tasks represent a common mechanism for execution and persistence. By registering a task configured to execute a payload upon system boot or user logon, execution is achieved across system restarts without requiring interactive user involvement. The use of native tools (`schtasks.exe` or COM interfaces) blends into legitimate administrative activity.

For related context, see [mitre-attack-quick-map.md](file:///d:/Basework/docs/mitre-attack-quick-map.md) (T1053) and [registry-hives-and-persistence.md](file:///d:/Basework/docs/registry-hives-and-persistence.md).

### Event IDs
Monitoring Task Scheduler involves several Security log events when auditing is enabled:
- **4698**: A scheduled task was created.
- **4699**: A scheduled task was deleted.
- **4700**: A scheduled task was enabled.
- **4701**: A scheduled task was disabled.
- **4702**: A scheduled task was updated.
- **4624/4625**: Logon Type 4 (Batch) is observed when a task runs under a specific user context.
- **106 (TaskScheduler Operational)**: Task started.
- **129 (TaskScheduler Operational)**: Task process created.

## Further Reading

- [Task Scheduler Start Page (Microsoft Learn)](https://learn.microsoft.com/en-us/windows/win32/taskschd/task-scheduler-start-page)
- [MITRE ATT&CK: Scheduled Task/Job (T1053)](https://attack.mitre.org/techniques/T1053/)
