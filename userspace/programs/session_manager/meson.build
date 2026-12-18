session_manager_include = include_directories('include')

session_manager_client = static_library('session_manager_client',
	sources : files('lib/session_manager.c'),
	c_args : userspace_c_args,
	include_directories : [userspace_runtime_inc, session_manager_include],
	pic : false,
	install : false,
)

session_manager_dep = declare_dependency(
	include_directories : session_manager_include,
	link_with : session_manager_client
)

session_manager_elf = executable('session_manager.elf',
	sources : files('src/main.c',
		'src/server.c',
		'src/credentials.c',
		'src/credentials_file.c'
	),
	c_args : userspace_c_args,
	include_directories : userspace_inc,
	dependencies : [context_manager_dep, identity_manager_dep, userspace_yaml_dep, userspace_argon2_dep, registry_publication_dep],
	link_whole : userspace_crt,
	link_with : userspace_link_libs,
	link_args : userspace_link_args,
	install : false,
	link_depends : files(userspace_linker_file),
)

userspace_programs += session_manager_elf

if get_option('tests')
	hosted_test_suites += [{
		'name': 'session_credentials',
		'sources': files('test/credentials.c', 'src/credentials.c', '../../../test/mocks/base/display.c') + argon2_sources,
		'include_directories': [include_directories('../../include', 'src'), argon2_inc],
		'c_args': ['-DARGON2_NO_THREADS'],
		'link_target': 'libyaml',
		'suites': ['unit', 'userspace'],
	},
	{
		'name': 'session_server',
		'sources': files('test/server.c', 'src/server.c'),
		'include_directories': [include_directories('../../include', 'src')],
		'dependencies': [context_manager_protocol_dep, identity_manager_protocol_dep],
		'link_target': 'base',
		'suites': ['unit', 'userspace'],
	},
	{
		'name': 'session_client',
		'sources': files('test/client.c', 'lib/session_manager.c'),
		'include_directories': [include_directories('../../include'), session_manager_include],
		'link_target': 'base',
		'suites': ['unit', 'userspace'],
	}]
endif
