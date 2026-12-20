login_include = include_directories('include')

login_protocol_dep = declare_dependency(
	include_directories : login_include,
)

login_elf = executable('login.elf',
	sources : files(
		'src/main.c',
		'src/auth.c',
		'src/frontend.c',
		'src/tty.c'
	),
	c_args : userspace_c_args,
	include_directories : [userspace_inc, login_include],
	dependencies : [session_manager_dep, identity_manager_dep, tty_session_dep, loader_dep, vfs_dep],
	link_whole : userspace_crt,
	link_with : userspace_link_libs,
	link_args : userspace_link_args,
	install : false,
	link_depends : files(userspace_linker_file),
)

userspace_programs += login_elf

if get_option('tests')
	hosted_test_suites += [{
		'name': 'login_auth',
		'sources': files('test/auth.c', 'src/auth.c'),
		'include_directories': [include_directories('../../include', 'src')],
		'dependencies': [identity_manager_protocol_dep, session_manager_protocol_dep],
		'link_target': 'base',
		'suites': ['unit', 'userspace'],
	},
	{
		'name': 'login_tty',
		'sources': files('test/tty.c', 'src/tty.c'),
		'include_directories': [include_directories('../../include', 'src')],
		'dependencies': [tty_session_protocol_dep],
		'link_target': 'base',
		'suites': ['unit', 'userspace'],
	},
	{
		'name': 'login_frontend',
		'sources': files('test/frontend.c', 'src/frontend.c', '../../../test/mocks/base/display.c'),
		'include_directories': [include_directories('../../include', 'src')],
		'dependencies': [session_manager_protocol_dep],
		'link_target': 'base',
		'suites': ['unit', 'userspace'],
	}]
endif
