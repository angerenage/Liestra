registry_elf = executable('registry.elf',
	sources : files(
		'src/main.c',
		'src/context.c',
		'src/factory.c',
		'src/registry.c',
		'src/server.c',
		'src/shadow.c',
	),
	c_args : userspace_c_args,
	include_directories : [userspace_inc, registry_publication_include],
	dependencies : context_manager_dep,
	link_whole : userspace_crt,
	link_with : userspace_link_libs,
	link_args : userspace_link_args,
	install : false,
	link_depends : files(userspace_linker_file),
)

userspace_programs += registry_elf

if get_option('tests')
	hosted_test_suites += [{
		'name': 'registry_context',
		'sources': files('test/context.c', 'src/context.c', '../context_manager/lib/context_manager.c'),
		'include_directories': [include_directories('../../include', 'src'), context_manager_include, registry_publication_include],
		'link_target': 'base',
		'suites': ['unit', 'userspace'],
	},
	{
		'name': 'registry_publication',
		'sources': files('test/publication.c', 'src/registry.c', 'src/shadow.c'),
		'include_directories': [include_directories('../../include', 'src'), registry_publication_include],
		'link_target': 'base',
		'suites': ['unit', 'userspace'],
	},
	{
		'name': 'registry_shadow',
		'sources': files('test/shadow.c', 'src/registry.c', 'src/shadow.c'),
		'include_directories': [include_directories('../../include', 'src'), registry_publication_include],
		'link_target': 'base',
		'suites': ['unit', 'userspace'],
	},
	{
		'name': 'registry_factory',
		'sources': files('test/factory.c', 'src/factory.c'),
		'include_directories': [include_directories('../../include', 'src'), registry_publication_include],
		'link_target': 'base',
		'suites': ['unit', 'userspace'],
	}]
endif
