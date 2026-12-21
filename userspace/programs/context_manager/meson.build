context_manager_include = include_directories('include')
context_manager_protocol_dep = declare_dependency(include_directories : context_manager_include)
context_manager_client_sources = files('lib/context_manager.c')

context_manager_client = static_library('context_manager_client',
	sources : context_manager_client_sources,
	c_args : userspace_c_args,
	include_directories : [userspace_inc, context_manager_include],
	pic : false,
	install : false,
)

context_manager_dep = declare_dependency(
	include_directories : context_manager_include,
	link_with : context_manager_client,
)

process_inspection_client = static_library('process_inspection_client',
	sources : files('lib/process_inspection.c'),
	c_args : userspace_c_args,
	include_directories : [userspace_inc, context_manager_include],
	pic : false,
	install : false,
)

process_inspection_dep = declare_dependency(
	include_directories : context_manager_include,
	link_with : process_inspection_client,
)

context_manager_elf = executable('context_manager.elf',
	sources : files('src/main.c', 'src/server.c'),
	c_args : userspace_c_args,
	include_directories : userspace_inc,
	dependencies : registry_publication_dep,
	link_whole : userspace_crt,
	link_with : userspace_link_libs,
	link_args : userspace_link_args,
	install : false,
	link_depends : files(userspace_linker_file),
)

userspace_programs += context_manager_elf

if get_option('tests')
	context_manager_host_client_dep = declare_dependency(
		sources : context_manager_client_sources,
		dependencies : context_manager_protocol_dep,
	)

	hosted_test_suites += [{
		'name': 'context_manager_creation',
		'sources': files('test/creation.c', 'src/server.c'),
		'include_directories': [include_directories('src')],
		'dependencies': [registry_protocol_dep],
		'link_target': 'base',
		'suites': ['unit', 'userspace'],
	}]
endif
