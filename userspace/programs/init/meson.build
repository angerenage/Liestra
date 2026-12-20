init_elf = executable('init.elf',
	sources : files(
		'src/main.c',
		'src/init_crt0.c',
		'src/arguments.c',
		'src/configuration.c',
		'src/launcher.c',
		'src/identity.c',
		'src/session.c',
		'src/terminal.c',
		'src/device_manager.c',
		'src/output_stream.c',
		'src/root_pivot.c',
		'src/supervisor.c',
		'src/supervisor_policy.c',
	),
	c_args : userspace_c_args,
	include_directories : userspace_inc,
	dependencies : [loader_dep, vfs_dep, context_manager_dep, identity_manager_dep, session_manager_protocol_dep, device_manager_dep, login_protocol_dep, terminal_private_protocol_dep, tty_session_protocol_dep, text_input_protocol_dep, userspace_yaml_dep],
	link_with : userspace_link_libs,
	link_args : userspace_link_args,
	install : false,
	link_depends : files(userspace_linker_file),
)

userspace_programs += init_elf

if get_option('tests')
	hosted_test_suites += [{
		'name': 'init_output_stream',
		'sources': files('test/output_stream.c', '../../../test/mocks/base/display.c'),
		'include_directories': [include_directories('../../include')],
		'link_target': 'base',
		'suites': ['unit', 'userspace'],
	},
	{
		'name': 'init_identity',
		'sources': files('test/identity.c', 'src/identity.c'),
		'include_directories': [include_directories('../../include')],
		'dependencies': [identity_manager_protocol_dep],
		'link_target': 'base',
		'suites': ['unit', 'userspace'],
	},
	{
		'name': 'init_terminal',
		'sources': files('test/terminal.c', 'src/terminal.c'),
		'include_directories': [include_directories('../../include')],
		'dependencies': [terminal_private_protocol_dep],
		'link_target': 'base',
		'suites': ['unit', 'userspace'],
	},
	{
		'name': 'init_session',
		'sources': files('test/session.c', 'src/session.c'),
		'include_directories': [include_directories('../../include')],
		'dependencies': [context_manager_protocol_dep, identity_manager_protocol_dep, session_manager_protocol_dep],
		'link_target': 'base',
		'suites': ['unit', 'userspace'],
	},
	{
		'name': 'init',
		'sources': files(
			'test/arguments.c',
			'src/arguments.c',
			'src/supervisor_policy.c',
		),
		'include_directories': [include_directories('../../include')],
		'link_target': 'base',
		'suites': ['unit', 'userspace'],
	}]
endif
