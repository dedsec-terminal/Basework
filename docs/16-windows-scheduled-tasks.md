# Windows Scheduled Tasks

## Fundamentals

Task Scheduler is a native Windows component that enables the automated execution of tasks at predefined times or in response to specific events. The architecture relies on the Task Scheduler service (`schedule` service) which manages the execution environment and task registration.

Tasks are composed of:
- **Triggers**: Conditions that start the task (time-based, event-based, boot-time, logon, idle state).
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
- `<Triggers>`: Child elements define specific trigger types (e.g., `<TimeTrigger>`, `<LogonTrigger>`).
- `<Principals>`: Defines the `<UserId>` and `<RunLevel>` (e.g., `HighestAvailable`).
- `<Actions>`: Contains elements like `<Exec>` defining the `<Command>` and `<Arguments>`.

### Persistence Mechanism
Scheduled tasks represent a common mechanism for execution and persistence. By registering a task configured to execute a payload upon system boot or user logon, execution is achieved across system restarts without requiring interactive user involvement. The use of native tools (`schtasks.exe` or COM interfaces) blends into legitimate administrative activity.

For related context, see [13-mitre-attack-quick-map.md](file:///d:/Basework/docs/13-mitre-attack-quick-map.md) (T1053) and [10-registry-hives-and-persistence.md](file:///d:/Basework/docs/10-registry-hives-and-persistence.md).

### Event IDs
Monitoring Task Scheduler involves several Security log events when auditing is enabled:
- **4698**: A scheduled task was created.
- **4699**: A scheduled task was deleted.
- **4700**: A scheduled task was enabled.
- **4701**: A scheduled task was disabled.
- **4702**: A scheduled task was updated.

## Further Reading

- [Task Scheduler Start Page (Microsoft Learn)](https://learn.microsoft.com/en-us/windows/win32/taskschd/task-scheduler-start-page)
- [MITRE ATT&CK: Scheduled Task/Job (T1053)](https://attack.mitre.org/techniques/T1053/)
