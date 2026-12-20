tty_session_include = include_directories('include')

tty_session_client = static_library('tty_session_client',
	sources : files('lib/tty_session.c'),
	c_args : userspace_c_args,
	include_directories : [userspace_runtime_inc, tty_session_include],
	pic : false,
	install : false,
)

tty_session_protocol_dep = declare_dependency(
	include_directories : tty_session_include,
)

tty_session_dep = declare_dependency(
	include_directories : tty_session_include,
	link_with : tty_session_client,
)

tty_session_elf = executable('tty_session.elf',
	sources : files(
		'src/main.c',
		'src/session.c',
		'src/discipline.c'
	),
	c_args : userspace_c_args,
	include_directories : [userspace_inc, tty_session_include],
	dependencies : [terminal_private_dep, registry_publication_dep],
	link_whole : userspace_crt,
	link_with : userspace_link_libs,
	link_args : userspace_link_args,
	install : false,
	link_depends : files(userspace_linker_file),
)

userspace_programs += tty_session_elf

if get_option('tests')
	hosted_test_suites += [{
		'name': 'tty_client',
		'sources': files('test/client.c', 'lib/tty_session.c', '../../../test/mocks/base/display.c'),
		'include_directories': [include_directories('../../include'), tty_session_include],
		'link_target': 'base',
		'suites': ['unit', 'userspace'],
	},
	{
		'name': 'tty_discipline',
		'sources': files('test/discipline.c', 'src/discipline.c'),
		'include_directories': [include_directories('../../include', 'src'), tty_session_include],
		'link_target': 'base',
		'suites': ['unit', 'userspace'],
	},
	{
		'name': 'tty_server',
		'sources': files('test/server.c', 'src/discipline.c', '../../../test/mocks/base/display.c'),
		'include_directories': [include_directories('../../include', 'src'), tty_session_include, terminal_private_include,
			registry_publication_include],
		'link_target': 'base',
		'suites': ['unit', 'userspace'],
	}]
endif
